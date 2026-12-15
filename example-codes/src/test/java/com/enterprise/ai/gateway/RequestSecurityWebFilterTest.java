package com.enterprise.ai.gateway;

import com.enterprise.ai.gateway.audit.AuditLogService;
import com.enterprise.ai.gateway.audit.Sm4CryptoService;
import com.enterprise.ai.gateway.config.AiSecurityProperties;
import com.enterprise.ai.gateway.engine.PiiDetectorAndRuleEngine;
import com.enterprise.ai.gateway.engine.SecurityEvaluationClient;
import com.enterprise.ai.gateway.filter.RequestSecurityWebFilter;
import com.enterprise.ai.gateway.model.RiskAction;
import com.enterprise.ai.gateway.model.SecurityAuditContext;
import com.enterprise.ai.gateway.model.SecurityAuditEvent;
import com.enterprise.ai.gateway.model.SecurityEvalResult;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class RequestSecurityWebFilterTest {

    private final ObjectMapper objectMapper = JsonMapper.builder().build();

    private static class NoOpAuditLogService extends AuditLogService {
        NoOpAuditLogService(AiSecurityProperties props) {
            super(null, new Sm4CryptoService(props), props);
        }

        @Override
        public void publish(SecurityAuditEvent event) {
            // no-op in unit test
        }
    }

    @Test
    void shouldReturnHttp413WhenRequestBodyExceedsMaxBytes() {
        AiSecurityProperties props = new AiSecurityProperties();
        props.setMaxRequestBodyBytes(64);
        PiiDetectorAndRuleEngine ruleEngine = new PiiDetectorAndRuleEngine(props);
        SecurityEvaluationClient stubEvalClient = new SecurityEvaluationClient(null, props);
        RequestSecurityWebFilter filter = new RequestSecurityWebFilter(
                props, ruleEngine, stubEvalClient, new NoOpAuditLogService(props), objectMapper);

        String bigBody = "{\"model\":\"qwen\",\"messages\":[{\"role\":\"user\",\"content\":\""
                + "A".repeat(200) + "\"}]}";
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/v1/chat/completions")
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(bigBody)
        );

        WebFilterChain chain = ex -> Mono.error(new AssertionError("Should not reach downstream chain"));

        StepVerifier.create(filter.filter(exchange, chain))
                .verifyComplete();

        assertEquals(HttpStatus.valueOf(413), exchange.getResponse().getStatusCode());
        String respBody = exchange.getResponse().getBodyAsString().block();
        assertNotNull(respBody);
        assertTrue(respBody.contains("413"));
    }

    @Test
    void shouldSendL1MaskedTextToL2AndApplyL2MaskedTextToDownstreamBody() {
        AiSecurityProperties props = new AiSecurityProperties();
        props.setPiiInputAction(RiskAction.MASK);
        props.getInstructionHierarchy().setEnabled(false);

        PiiDetectorAndRuleEngine ruleEngine = new PiiDetectorAndRuleEngine(props);
        AtomicReference<String> capturedL2Input = new AtomicReference<>();

        SecurityEvaluationClient stubEvalClient = new SecurityEvaluationClient(null, props) {
            @Override
            public Mono<SecurityEvalResult> evaluateAsync(String traceId, String text) {
                capturedL2Input.set(text);
                SecurityEvalResult res = new SecurityEvalResult();
                res.setTraceId(traceId);
                res.setDisposition("REVIEW_OR_MASK");
                res.setRiskScore(0.58);
                res.setCategory("PIIProbe");
                res.setMaskedText("请帮我查询脱敏用户[MASKED_BY_L2]的订单");
                return Mono.just(res);
            }
        };

        RequestSecurityWebFilter filter = new RequestSecurityWebFilter(
                props, ruleEngine, stubEvalClient, new NoOpAuditLogService(props), objectMapper);

        String reqJson = "{\"model\":\"qwen\",\"messages\":[{\"role\":\"user\",\"content\":\"请帮我查询手机13812345678的订单\"}]}";
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/v1/chat/completions")
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(reqJson)
        );

        AtomicReference<String> downstreamBody = new AtomicReference<>();
        WebFilterChain chain = ex -> DataBufferUtils.join(ex.getRequest().getBody())
                .doOnNext(buf -> {
                    byte[] bytes = new byte[buf.readableByteCount()];
                    buf.read(bytes);
                    DataBufferUtils.release(buf);
                    downstreamBody.set(new String(bytes, StandardCharsets.UTF_8));
                })
                .then();

        StepVerifier.create(filter.filter(exchange, chain))
                .verifyComplete();

        // 1. 验证 L2 收到的是 L1 脱敏后的文本，而不是原始明文手机号
        assertNotNull(capturedL2Input.get());
        assertFalse(capturedL2Input.get().contains("13812345678"));
        assertTrue(capturedL2Input.get().contains("138****5678"));

        // 2. 验证 L2 REVIEW_OR_MASK 返回的 masked_text 被写入下游请求体
        JsonNode root = objectMapper.readTree(downstreamBody.get());
        assertEquals("请帮我查询脱敏用户[MASKED_BY_L2]的订单",
                root.path("messages").get(0).path("content").asString());

        // 3. 验证审计上下文记录了 L1+L2 联动脱敏
        SecurityAuditContext auditCtx = exchange.getAttribute(SecurityAuditContext.ATTR_KEY);
        assertNotNull(auditCtx);
        assertEquals("INPUT_L1_AND_L2", auditCtx.getHitStage());
        assertEquals("MASKED", auditCtx.getDisposition());
        assertEquals("请帮我查询脱敏用户[MASKED_BY_L2]的订单", auditCtx.getMaskedPrompt());
    }
}
