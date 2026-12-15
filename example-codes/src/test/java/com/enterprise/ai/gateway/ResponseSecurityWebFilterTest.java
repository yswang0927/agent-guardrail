package com.enterprise.ai.gateway;

import com.enterprise.ai.gateway.audit.AuditLogService;
import com.enterprise.ai.gateway.audit.Sm4CryptoService;
import com.enterprise.ai.gateway.config.AiSecurityProperties;
import com.enterprise.ai.gateway.engine.OutputSecurityEvaluationClient;
import com.enterprise.ai.gateway.engine.PiiDetectorAndRuleEngine;
import com.enterprise.ai.gateway.filter.ResponseSecurityWebFilter;
import com.enterprise.ai.gateway.model.SecurityAuditContext;
import com.enterprise.ai.gateway.model.SecurityAuditEvent;
import com.enterprise.ai.gateway.model.SecurityEvalResult;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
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

import static org.junit.jupiter.api.Assertions.*;

class ResponseSecurityWebFilterTest {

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
    void shouldBlockNonStreamJsonResponseWhenAsyncOutputGuardReturnsBlock() {
        AiSecurityProperties props = new AiSecurityProperties();
        PiiDetectorAndRuleEngine ruleEngine = new PiiDetectorAndRuleEngine(props);

        OutputSecurityEvaluationClient stubOutputClient = new OutputSecurityEvaluationClient(null, props) {
            @Override
            public Mono<SecurityEvalResult> evaluateOutputAsync(String traceId, String outputText, String contextPrompt) {
                SecurityEvalResult res = new SecurityEvalResult();
                res.setTraceId(traceId);
                res.setDisposition("BLOCK");
                res.setRiskScore(0.95);
                res.setCategory("HarmfulContent");
                return Mono.just(res);
            }
        };

        ResponseSecurityWebFilter filter = new ResponseSecurityWebFilter(
                props, ruleEngine, stubOutputClient, new NoOpAuditLogService(props), objectMapper);

        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/v1/chat/completions").contentType(MediaType.APPLICATION_JSON)
        );
        SecurityAuditContext ctx = new SecurityAuditContext();
        ctx.setTraceId("resp-trace-1");
        ctx.setStartTimeNanos(System.nanoTime());
        ctx.setOriginalPrompt("测试提问");
        exchange.getAttributes().put(SecurityAuditContext.ATTR_KEY, ctx);

        String upstreamJson = "{\"id\":\"1\",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":\"语义层高危违规响应\"}}]}";
        WebFilterChain chain = ex -> {
            ex.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
            DataBuffer buf = DefaultDataBufferFactory.sharedInstance.wrap(upstreamJson.getBytes(StandardCharsets.UTF_8));
            return ex.getResponse().writeWith(Mono.just(buf));
        };

        StepVerifier.create(filter.filter(exchange, chain))
                .verifyComplete();

        String respBody = exchange.getResponse().getBodyAsString().block();
        assertNotNull(respBody);
        JsonNode root = objectMapper.readTree(respBody);
        assertEquals("[内容涉及敏感违规，安全策略已阻断输出]",
                root.path("choices").get(0).path("message").path("content").asString());
        assertEquals("content_filter",
                root.path("choices").get(0).path("finish_reason").asString());
    }

    @Test
    void shouldMaskNonStreamJsonResponseWhenAsyncOutputGuardReturnsReviewOrMask() {
        AiSecurityProperties props = new AiSecurityProperties();
        PiiDetectorAndRuleEngine ruleEngine = new PiiDetectorAndRuleEngine(props);

        OutputSecurityEvaluationClient stubOutputClient = new OutputSecurityEvaluationClient(null, props) {
            @Override
            public Mono<SecurityEvalResult> evaluateOutputAsync(String traceId, String outputText, String contextPrompt) {
                SecurityEvalResult res = new SecurityEvalResult();
                res.setTraceId(traceId);
                res.setDisposition("REVIEW_OR_MASK");
                res.setRiskScore(0.55);
                res.setCategory("PIIProbe");
                res.setMaskedText("脱敏后的模型回复[REDACTED]");
                return Mono.just(res);
            }
        };

        ResponseSecurityWebFilter filter = new ResponseSecurityWebFilter(
                props, ruleEngine, stubOutputClient, new NoOpAuditLogService(props), objectMapper);

        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/v1/chat/completions").contentType(MediaType.APPLICATION_JSON)
        );
        SecurityAuditContext ctx = new SecurityAuditContext();
        ctx.setTraceId("resp-trace-2");
        ctx.setStartTimeNanos(System.nanoTime());
        ctx.setOriginalPrompt("测试提问");
        exchange.getAttributes().put(SecurityAuditContext.ATTR_KEY, ctx);

        String upstreamJson = "{\"id\":\"2\",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",\"content\":\"包含待脱敏实体的回复\"}}]}";
        WebFilterChain chain = ex -> {
            ex.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
            DataBuffer buf = DefaultDataBufferFactory.sharedInstance.wrap(upstreamJson.getBytes(StandardCharsets.UTF_8));
            return ex.getResponse().writeWith(Mono.just(buf));
        };

        StepVerifier.create(filter.filter(exchange, chain))
                .verifyComplete();

        String respBody = exchange.getResponse().getBodyAsString().block();
        assertNotNull(respBody);
        JsonNode root = objectMapper.readTree(respBody);
        assertEquals("脱敏后的模型回复[REDACTED]",
                root.path("choices").get(0).path("message").path("content").asString());
    }
}
