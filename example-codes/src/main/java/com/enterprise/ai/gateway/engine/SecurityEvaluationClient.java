package com.enterprise.ai.gateway.engine;

import com.enterprise.ai.gateway.config.AiSecurityProperties;
import com.enterprise.ai.gateway.model.SecurityEvalResult;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerConfig;
import io.github.resilience4j.reactor.circuitbreaker.operator.CircuitBreakerOperator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.Map;

/**
 * L2 语义安全检测响应式客户端 (对接 Python 安全小模型服务)
 * 集成 Resilience4j Reactor 断路器与超时逃生兜底机制 (Fail-Open / Fail-Safe)
 */
@Component
public class SecurityEvaluationClient {

    private static final Logger log = LoggerFactory.getLogger(SecurityEvaluationClient.class);

    private final WebClient securityGuardWebClient;
    private final AiSecurityProperties properties;
    private final CircuitBreaker circuitBreaker;

    public SecurityEvaluationClient(@Qualifier("securityGuardWebClient") WebClient securityGuardWebClient,
                                    AiSecurityProperties properties) {
        this.securityGuardWebClient = securityGuardWebClient;
        this.properties = properties;

        CircuitBreakerConfig cbConfig = CircuitBreakerConfig.custom()
                .failureRateThreshold(30.0f)
                .slidingWindowSize(50)
                .minimumNumberOfCalls(10)
                .waitDurationInOpenState(Duration.ofSeconds(15))
                .permittedNumberOfCallsInHalfOpenState(5)
                .build();
        this.circuitBreaker = CircuitBreaker.of("ai-security-guard-l2", cbConfig);
    }

    public Mono<SecurityEvalResult> evaluateAsync(String traceId, String text) {
        AiSecurityProperties.GuardService guardCfg = properties.getGuardService();
        if (!guardCfg.isEnabled() || text == null || text.isBlank()) {
            SecurityEvalResult pass = new SecurityEvalResult();
            pass.setDisposition("PASS");
            pass.setCategory("Safe");
            return Mono.just(pass);
        }

        Map<String, Object> payload = Map.of(
                "trace_id", traceId,
                "prompt", text,
                "block_threshold", guardCfg.getBlockThreshold(),
                "review_threshold", guardCfg.getReviewThreshold()
        );

        return securityGuardWebClient.post()
                .uri(guardCfg.getUrl())
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(payload)
                .retrieve()
                .bodyToMono(SecurityEvalResult.class)
                .timeout(Duration.ofMillis(guardCfg.getTimeoutMs()))
                .transformDeferred(CircuitBreakerOperator.of(circuitBreaker))
                .onErrorResume(ex -> {
                    log.warn("[AI-Guard L2] 检测服务异常或熔断触发 (traceId={}), 启用逃生策略={}, 原因={}",
                            traceId, guardCfg.getFallbackMode(), ex.getMessage());
                    if (guardCfg.getFallbackMode() == AiSecurityProperties.FallbackMode.FAIL_SAFE) {
                        return Mono.just(SecurityEvalResult.failSafeBlock());
                    }
                    return Mono.just(SecurityEvalResult.failOpenPass());
                });
    }
}
