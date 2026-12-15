package com.enterprise.ai.gateway.filter;

import com.enterprise.ai.gateway.audit.AuditLogService;
import com.enterprise.ai.gateway.config.AiSecurityProperties;
import com.enterprise.ai.gateway.engine.PiiDetectorAndRuleEngine;
import com.enterprise.ai.gateway.model.CheckResult;
import com.enterprise.ai.gateway.model.SecurityAuditContext;
import com.enterprise.ai.gateway.model.SecurityAuditEvent;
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

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;

/**
 * 响应侧安全审计与改写过滤器 (纯 Spring WebFlux WebFilter)
 * 同时支持：
 * 1. 流式响应 (text/event-stream)：通过 SseStreamProcessor 滑动窗口实时脱敏替换与熔断断流
 * 2. 非流式响应 (application/json)：完整解析并改写 choices[0].message.content / choices[0].text
 * 3. 将输入+输出完整关联后异步写入安全审计日志表
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 5)
public class ResponseSecurityWebFilter implements WebFilter {

    private static final String BLOCK_RESPONSE_TEXT = "[内容涉及敏感违规，安全策略已阻断输出]";

    private final AiSecurityProperties properties;
    private final PiiDetectorAndRuleEngine ruleEngine;
    private final AuditLogService auditLogService;
    private final ObjectMapper objectMapper;

    public ResponseSecurityWebFilter(AiSecurityProperties properties,
                                     PiiDetectorAndRuleEngine ruleEngine,
                                     AuditLogService auditLogService,
                                     ObjectMapper objectMapper) {
        this.properties = properties;
        this.ruleEngine = ruleEngine;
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
                                    ruleEngine, auditLogService, objectMapper, bufferFactory, auditCtx, properties));
                    return super.writeWith(processedStream);
                }

                if (contentType != null && contentType.isCompatibleWith(MediaType.APPLICATION_JSON)) {
                    return DataBufferUtils.join(body)
                            .defaultIfEmpty(bufferFactory.wrap(new byte[0]))
                            .flatMap(dataBuffer -> {
                                byte[] rawBytes = new byte[dataBuffer.readableByteCount()];
                                dataBuffer.read(rawBytes);
                                DataBufferUtils.release(dataBuffer);

                                byte[] finalBytes = inspectAndRewriteJsonResponse(rawBytes, auditCtx);
                                getHeaders().remove(HttpHeaders.TRANSFER_ENCODING);
                                getHeaders().setContentLength(finalBytes.length);
                                return super.writeWith(Mono.just(bufferFactory.wrap(finalBytes)));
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

    private byte[] inspectAndRewriteJsonResponse(byte[] rawBytes, SecurityAuditContext auditCtx) {
        if (rawBytes.length == 0) {
            return rawBytes;
        }
        try {
            JsonNode root = objectMapper.readTree(rawBytes);
            if (!(root instanceof ObjectNode rootObj)) {
                return rawBytes;
            }

            String originalContent = extractResponseContent(rootObj);
            if (originalContent == null || originalContent.isEmpty()) {
                publishNonStreamAudit(auditCtx, "", "", false, false, null);
                return rawBytes;
            }

            CheckResult result = ruleEngine.checkOutput(originalContent);
            if (result.isBlocked()) {
                replaceResponseContent(rootObj, BLOCK_RESPONSE_TEXT, "content_filter");
                publishNonStreamAudit(auditCtx, originalContent, BLOCK_RESPONSE_TEXT, false, true, result);
                return objectMapper.writeValueAsBytes(rootObj);
            }

            if (result.isMasked()) {
                String masked = result.getMaskedText();
                replaceResponseContent(rootObj, masked, null);
                publishNonStreamAudit(auditCtx, originalContent, masked, true, false, result);
                return objectMapper.writeValueAsBytes(rootObj);
            }

            publishNonStreamAudit(auditCtx, originalContent, originalContent, false, false, null);
            return rawBytes;
        } catch (Exception e) {
            return rawBytes;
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
                                        CheckResult outputResult) {
        String disposition = ctx.getDisposition();
        String hitStage = ctx.getHitStage();
        double riskScore = ctx.getInputRiskScore();
        List<String> riskCodes = ctx.getRiskCodes();
        String category = ctx.getCategory();

        if (outputBlocked && outputResult != null) {
            disposition = "BLOCKED";
            hitStage = "OUTPUT_JSON";
            riskScore = Math.max(riskScore, outputResult.getRiskScore());
            riskCodes = outputResult.getRiskCodes();
            category = outputResult.getCategory();
        } else if (outputMasked && outputResult != null) {
            if (!"BLOCKED".equals(disposition)) {
                disposition = "MASKED";
            }
            hitStage = ctx.isInputMasked() ? "INPUT_AND_OUTPUT_JSON" : "OUTPUT_JSON";
            riskScore = Math.max(riskScore, outputResult.getRiskScore());
            riskCodes = outputResult.getRiskCodes();
            category = outputResult.getCategory();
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
