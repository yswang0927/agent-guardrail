package com.enterprise.ai.gateway.audit;

import com.enterprise.ai.gateway.config.AiSecurityProperties;
import com.enterprise.ai.gateway.model.SecurityAuditEvent;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.r2dbc.core.R2dbcEntityTemplate;
import org.springframework.stereotype.Service;
import reactor.core.Disposable;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Sinks;
import reactor.core.scheduler.Schedulers;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 异步非阻塞安全审计落库服务：
 * 1. 基于有界 ArrayBlockingQueue 的 Reactor Sinks 接收网关拦截/脱敏事件，绝不阻塞 Netty EventLoop，
 *    同时在数据库长期不可用时通过有界队列上限防止内存 OOM 堆积
 * 2. 按 batchSize / batchTimeoutMs 微批聚合后通过 R2DBC 异步写入数据表
 * 3. 对原始敏感 Prompt 与拦截响应原文采用国密 SM4 加密落盘
 */
@Service
public class AuditLogService {

    private static final Logger log = LoggerFactory.getLogger(AuditLogService.class);
    private static final int SUMMARY_MAX_LEN = 500;

    private final R2dbcEntityTemplate r2dbcTemplate;
    private final Sm4CryptoService sm4CryptoService;
    private final AiSecurityProperties properties;
    private final Sinks.Many<SecurityAuditEvent> auditSink;
    private final AtomicLong droppedCount = new AtomicLong(0);
    private Disposable subscription;

    public AuditLogService(R2dbcEntityTemplate r2dbcTemplate,
                           Sm4CryptoService sm4CryptoService,
                           AiSecurityProperties properties) {
        this.r2dbcTemplate = r2dbcTemplate;
        this.sm4CryptoService = sm4CryptoService;
        this.properties = properties;
        int capacity = Math.max(100, properties.getAudit().getMaxQueueCapacity());
        this.auditSink = Sinks.many().unicast().onBackpressureBuffer(new ArrayBlockingQueue<>(capacity));
    }

    @PostConstruct
    public void startConsumer() {
        int batchSize = Math.max(1, properties.getAudit().getBatchSize());
        long timeoutMs = Math.max(100, properties.getAudit().getBatchTimeoutMs());

        this.subscription = auditSink.asFlux()
                .bufferTimeout(batchSize, Duration.ofMillis(timeoutMs))
                .filter(batch -> !batch.isEmpty())
                .concatMap(this::persistBatch)
                .subscribeOn(Schedulers.boundedElastic())
                .subscribe(
                        count -> log.debug("[AI-Audit] 批量写入 {} 条安全审计日志成功", count),
                        err -> log.error("[AI-Audit] 审计消费流异常", err)
                );
    }

    @PreDestroy
    public void shutdown() {
        auditSink.tryEmitComplete();
        if (subscription != null && !subscription.isDisposed()) {
            subscription.dispose();
        }
    }

    /**
     * 非阻塞投递审计事件；当有界队列满时丢弃并记录限流告警，避免 OOM
     */
    public void publish(SecurityAuditEvent event) {
        if (event == null) return;
        if ("PASS".equalsIgnoreCase(event.disposition()) && !properties.getAudit().isAuditPassRequests()) {
            return;
        }
        Sinks.EmitResult result = auditSink.tryEmitNext(event);
        if (result == Sinks.EmitResult.FAIL_NON_SERIALIZED) {
            auditSink.emitNext(event, (signalType, emitResult) -> {
                if (emitResult == Sinks.EmitResult.FAIL_OVERFLOW) {
                    long dropped = droppedCount.incrementAndGet();
                    if (dropped == 1 || dropped % 100 == 0) {
                        log.warn("[AI-Audit] 审计缓冲队列已满 (capacity={}), 累计丢弃 {} 条审计事件 traceId={}",
                                properties.getAudit().getMaxQueueCapacity(), dropped, event.traceId());
                    }
                    return false;
                }
                return emitResult == Sinks.EmitResult.FAIL_NON_SERIALIZED;
            });
        } else if (result == Sinks.EmitResult.FAIL_OVERFLOW) {
            long dropped = droppedCount.incrementAndGet();
            if (dropped == 1 || dropped % 100 == 0) {
                log.warn("[AI-Audit] 审计缓冲队列已满 (capacity={}), 累计丢弃 {} 条审计事件 traceId={}",
                        properties.getAudit().getMaxQueueCapacity(), dropped, event.traceId());
            }
        }
    }

    public long getDroppedCount() {
        return droppedCount.get();
    }

    /**
     * 直接异步落库 (用于单元测试验证或紧急高危事件同步刷盘)
     */
    public Mono<AuditLogEntity> saveImmediate(SecurityAuditEvent event) {
        return r2dbcTemplate.insert(toEntity(event));
    }

    private Mono<Integer> persistBatch(List<SecurityAuditEvent> batch) {
        return Flux.fromIterable(batch)
                .map(this::toEntity)
                .flatMap(entity -> r2dbcTemplate.insert(entity)
                        .onErrorResume(ex -> {
                            log.error("[AI-Audit] 单条审计日志入库失败 traceId={}", entity.getTraceId(), ex);
                            return Mono.empty();
                        }), 8)
                .count()
                .map(Long::intValue);
    }

    private AuditLogEntity toEntity(SecurityAuditEvent event) {
        AuditLogEntity entity = new AuditLogEntity();
        entity.setTraceId(event.traceId());
        entity.setSessionId(event.sessionId());
        entity.setClientIp(event.clientIp());
        entity.setUserId(event.userId());
        entity.setAppId(event.appId());
        entity.setTargetModel(event.targetModel());
        entity.setRequestPath(event.requestPath());
        entity.setRequestType(event.requestType());
        entity.setHitStage(event.hitStage());
        entity.setDisposition(event.disposition());
        entity.setRiskScore(event.riskScore());
        entity.setRiskCodes(event.riskCodes() == null ? "" : String.join(",", event.riskCodes()));
        entity.setCategory(event.category());
        entity.setInputMasked(event.inputMasked());
        entity.setOutputMasked(event.outputMasked());
        entity.setPromptMaskedSummary(truncate(event.maskedPrompt()));
        entity.setOriginalPromptCipher(sm4CryptoService.encrypt(event.originalPrompt()));
        entity.setResponseMaskedSummary(truncate(event.maskedResponse()));
        entity.setOriginalResponseCipher(sm4CryptoService.encrypt(event.originalResponse()));
        entity.setGatewayLatencyMs(event.gatewayLatencyMs());
        entity.setSecurityLatencyMs(event.securityLatencyMs());
        entity.setCreatedAt(event.createdAt() != null ? event.createdAt() : Instant.now());
        return entity;
    }

    private String truncate(String text) {
        if (text == null) return null;
        return text.length() <= SUMMARY_MAX_LEN ? text : text.substring(0, SUMMARY_MAX_LEN) + "...";
    }
}
