package com.enterprise.ai.gateway.filter;

import com.enterprise.ai.gateway.audit.AuditLogService;
import com.enterprise.ai.gateway.config.AiSecurityProperties;
import com.enterprise.ai.gateway.engine.OutputSecurityEvaluationClient;
import com.enterprise.ai.gateway.engine.PiiDetectorAndRuleEngine;
import com.enterprise.ai.gateway.model.CheckResult;
import com.enterprise.ai.gateway.model.SecurityAuditContext;
import com.enterprise.ai.gateway.model.SecurityAuditEvent;
import com.enterprise.ai.gateway.model.SecurityEvalResult;
import org.reactivestreams.Publisher;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferFactory;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.http.server.reactive.ServerHttpResponseDecorator;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.time.Instant;
import java.util.List;

/**
 * 响应侧安全审计与改写过滤器 (纯 Spring WebFlux WebFilter)
 * 同时支持：
 * 1. 流式响应 (text/event-stream)：通过 SseStreamProcessor 滑动窗口实时脱敏 + 句末异步输出安全模型复核与熔断断流
 * 2. 非流式响应 (application/json)：L1 确定性规则 + L2 输出侧安全模型异步完整审核与改写
 * 3. 将输入+输出完整关联后异步写入安全审计日志表
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 5)
public class ResponseSecurityWebFilter implements WebFilter {

    private static final String BLOCK_RESPONSE_TEXT = "[内容涉及敏感违规，安全策略已阻断输出]";

    private final AiSecurityProperties properties;
    private final PiiDetectorAndRuleEngine ruleEngine;
    private final OutputSecurityEvaluationClient outputEvalClient;
    private final AuditLogService auditLogService;
    private final ObjectMapper objectMapper;

    public ResponseSecurityWebFilter(AiSecurityProperties properties,
                                     PiiDetectorAndRuleEngine ruleEngine,
                                     OutputSecurityEvaluationClient outputEvalClient,
                                     AuditLogService auditLogService,
                                     ObjectMapper objectMapper) {
        this.properties = properties;
        this.ruleEngine = ruleEngine;
        this.outputEvalClient = outputEvalClient;
        this.auditLogService = auditLogService;
        this.objectMapper = objectMapper;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        if (!properties.isEnabled()) {
            return chain.filter(exchange);
        }
        String path = exchange.getRequest().getURI().getPath();
        if (properties.getInterceptPaths().stream().noneMatch(path::startsWith)) {
            return chain.filter(exchange);
        }

        ServerHttpResponse originalResponse = exchange.getResponse();
        DataBufferFactory bufferFactory = originalResponse.bufferFactory();

        ServerHttpResponseDecorator decoratedResponse = new ServerHttpResponseDecorator(originalResponse) {
            @Override
            public Mono<Void> writeWith(Publisher<? extends DataBuffer> body) {
                SecurityAuditContext auditCtx = exchange.getAttribute(SecurityAuditContext.ATTR_KEY);
                // 若请求侧已直接返回 403 错误阻断响应，不再重复走输出检测
                if (auditCtx == null || "BLOCKED".equals(auditCtx.getDisposition())) {
                    return super.writeWith(body);
                }

                MediaType contentType = getHeaders().getContentType();
                if (contentType != null && contentType.isCompatibleWith(MediaType.TEXT_EVENT_STREAM)) {
                    Flux<DataBuffer> processedStream = Flux.from(body)
                            .cast(DataBuffer.class)
                            .transform(new SseStreamProcessor(
                                    ruleEngine, outputEvalClient, auditLogService,
                                    objectMapper, bufferFactory, auditCtx, properties));
                    return super.writeWith(processedStream);
                }

                if (contentType != null && contentType.isCompatibleWith(MediaType.APPLICATION_JSON)) {
                    return DataBufferUtils.join(body)
                            .defaultIfEmpty(bufferFactory.wrap(new byte[0]))
                            .flatMap(dataBuffer -> {
                                byte[] rawBytes = new byte[dataBuffer.readableByteCount()];
                                dataBuffer.read(rawBytes);
                                DataBufferUtils.release(dataBuffer);

                                return inspectAndRewriteJsonResponseAsync(rawBytes, auditCtx)
                                        .flatMap(finalBytes -> {
                                            getHeaders().remove(HttpHeaders.TRANSFER_ENCODING);
                                            getHeaders().setContentLength(finalBytes.length);
                                            return super.writeWith(Mono.just(bufferFactory.wrap(finalBytes)));
                                        });
                            });
                }

                return super.writeWith(body);
            }

            @Override
            public Mono<Void> writeAndFlushWith(Publisher<? extends Publisher<? extends DataBuffer>> body) {
                return writeWith(Flux.from(body).flatMapSequential(p -> p));
            }
        };

        return chain.filter(exchange.mutate().response(decoratedResponse).build());
    }

    private Mono<byte[]> inspectAndRewriteJsonResponseAsync(byte[] rawBytes, SecurityAuditContext auditCtx) {
        if (rawBytes.length == 0) {
            return Mono.just(rawBytes);
        }
        ObjectNode rootObj;
        String originalContent;
        try {
            JsonNode root = objectMapper.readTree(rawBytes);
            if (!(root instanceof ObjectNode obj)) {
                return Mono.just(rawBytes);
            }
            rootObj = obj;
            originalContent = extractResponseContent(rootObj);
        } catch (Exception e) {
            return Mono.just(rawBytes);
        }

        if (originalContent == null || originalContent.isEmpty()) {
            publishNonStreamAudit(auditCtx, "", "", false, false, null, null);
            return Mono.just(rawBytes);
        }

        // 1. L1 确定性规则与 PII 检测
        CheckResult l1Result = ruleEngine.checkOutput(originalContent);
        if (l1Result.isBlocked()) {
            replaceResponseContent(rootObj, BLOCK_RESPONSE_TEXT, "content_filter");
            publishNonStreamAudit(auditCtx, originalContent, BLOCK_RESPONSE_TEXT, false, true, l1Result, null);
            return Mono.just(safeWriteBytes(rootObj, rawBytes));
        }

        String textAfterL1 = l1Result.isMasked() ? l1Result.getMaskedText() : originalContent;

        // 2. L2 输出侧异步安全模型完整审核
        if (outputEvalClient == null || !properties.getOutputGuardService().isEnabled()) {
            if (l1Result.isMasked()) {
                replaceResponseContent(rootObj, textAfterL1, null);
                publishNonStreamAudit(auditCtx, originalContent, textAfterL1, true, false, l1Result, null);
                return Mono.just(safeWriteBytes(rootObj, rawBytes));
            }
            publishNonStreamAudit(auditCtx, originalContent, originalContent, false, false, null, null);
            return Mono.just(rawBytes);
        }

        return outputEvalClient.evaluateOutputAsync(auditCtx.getTraceId(), textAfterL1, auditCtx.getOriginalPrompt())
                .map(l2Result -> {
                    if (l2Result.isBlocked()) {
                        replaceResponseContent(rootObj, BLOCK_RESPONSE_TEXT, "content_filter");
                        publishNonStreamAudit(auditCtx, originalContent, BLOCK_RESPONSE_TEXT,
                                l1Result.isMasked(), true, l1Result, l2Result);
                        return safeWriteBytes(rootObj, rawBytes);
                    }

                    String finalText = textAfterL1;
                    boolean l2Masked = false;
                    if (l2Result.isReviewOrMask()
                            && l2Result.getMaskedText() != null
                            && !l2Result.getMaskedText().isBlank()
                            && !l2Result.getMaskedText().equals(textAfterL1)) {
                        finalText = l2Result.getMaskedText();
                        l2Masked = true;
                    }

                    boolean anyOutputMasked = l1Result.isMasked() || l2Masked;
                    if (anyOutputMasked) {
                        replaceResponseContent(rootObj, finalText, null);
                        publishNonStreamAudit(auditCtx, originalContent, finalText,
                                true, false, l1Result, l2Masked ? l2Result : null);
                        return safeWriteBytes(rootObj, rawBytes);
                    }

                    publishNonStreamAudit(auditCtx, originalContent, originalContent,
                            false, false, null, l2Result.isFailOpenTriggered() ? l2Result : null);
                    return rawBytes;
                });
    }

    private byte[] safeWriteBytes(ObjectNode rootObj, byte[] fallback) {
        try {
            return objectMapper.writeValueAsBytes(rootObj);
        } catch (Exception e) {
            return fallback;
        }
    }

    private String extractResponseContent(ObjectNode rootObj) {
        JsonNode choices = rootObj.get("choices");
        if (choices instanceof ArrayNode arr && !arr.isEmpty()) {
            JsonNode first = arr.get(0);
            JsonNode msgContent = first.path("message").path("content");
            if (msgContent.isString()) {
                return msgContent.asString();
            }
            JsonNode textNode = first.path("text");
            if (textNode.isString()) {
                return textNode.asString();
            }
        }
        return null;
    }

    private void replaceResponseContent(ObjectNode rootObj, String newContent, String newFinishReason) {
        JsonNode choices = rootObj.get("choices");
        if (choices instanceof ArrayNode arr && !arr.isEmpty() && arr.get(0) instanceof ObjectNode firstObj) {
            if (firstObj.has("message") && firstObj.get("message") instanceof ObjectNode msgObj) {
                msgObj.put("content", newContent);
            } else if (firstObj.has("text")) {
                firstObj.put("text", newContent);
            }
            if (newFinishReason != null) {
                firstObj.put("finish_reason", newFinishReason);
            }
        }
    }

    private void publishNonStreamAudit(SecurityAuditContext ctx,
                                        String originalResp,
                                        String maskedResp,
                                        boolean outputMasked,
                                        boolean outputBlocked,
                                        CheckResult l1Result,
                                        SecurityEvalResult l2Result) {
        String disposition = ctx.getDisposition();
        String hitStage = ctx.getHitStage();
        double riskScore = ctx.getInputRiskScore();
        List<String> riskCodes = ctx.getRiskCodes();
        String category = ctx.getCategory();

        if (outputBlocked) {
            disposition = "BLOCKED";
            if (l2Result != null && l2Result.isBlocked()) {
                hitStage = "OUTPUT_L2_JSON";
                riskScore = Math.max(riskScore, l2Result.getRiskScore());
                riskCodes = l2Result.toRiskCodes();
                category = l2Result.getCategory();
            } else if (l1Result != null) {
                hitStage = "OUTPUT_JSON";
                riskScore = Math.max(riskScore, l1Result.getRiskScore());
                riskCodes = l1Result.getRiskCodes();
                category = l1Result.getCategory();
            }
        } else if (outputMasked) {
            if (!"BLOCKED".equals(disposition)) {
                disposition = "MASKED";
            }
            if (l2Result != null && l2Result.isReviewOrMask()) {
                hitStage = ctx.isInputMasked() ? "INPUT_AND_OUTPUT_L2_JSON" : "OUTPUT_L2_JSON";
                riskScore = Math.max(riskScore, l2Result.getRiskScore());
                riskCodes = l2Result.toRiskCodes();
                category = l2Result.getCategory();
            } else if (l1Result != null) {
                hitStage = ctx.isInputMasked() ? "INPUT_AND_OUTPUT_JSON" : "OUTPUT_JSON";
                riskScore = Math.max(riskScore, l1Result.getRiskScore());
                riskCodes = l1Result.getRiskCodes();
                category = l1Result.getCategory();
            }
        } else if (l2Result != null && l2Result.isFailOpenTriggered() && "PASS".equals(disposition)) {
            disposition = "FAIL_OPEN";
            hitStage = "OUTPUT_L2_FALLBACK";
        }

        long gatewayMs = (System.nanoTime() - ctx.getStartTimeNanos()) / 1_000_000;
        auditLogService.publish(new SecurityAuditEvent(
                ctx.getTraceId(),
                ctx.getSessionId(),
                ctx.getClientIp(),
                ctx.getUserId(),
                ctx.getAppId(),
                ctx.getTargetModel(),
                ctx.getRequestPath(),
                "NON_STREAM",
                hitStage,
                disposition,
                riskScore,
                riskCodes,
                category,
                ctx.isInputMasked(),
                outputMasked,
                ctx.getOriginalPrompt(),
                ctx.getMaskedPrompt(),
                originalResp,
                maskedResp,
                gatewayMs,
                ctx.getSecurityCheckLatencyMs(),
                Instant.now()
        ));
    }
}
