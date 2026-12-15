package com.enterprise.ai.gateway;

import com.enterprise.ai.gateway.config.AiSecurityProperties;
import com.enterprise.ai.gateway.engine.OutputSecurityEvaluationClient;
import com.enterprise.ai.gateway.engine.PiiDetectorAndRuleEngine;
import com.enterprise.ai.gateway.filter.SseStreamProcessor;
import com.enterprise.ai.gateway.model.RiskAction;
import com.enterprise.ai.gateway.model.SecurityAuditContext;
import com.enterprise.ai.gateway.model.SecurityEvalResult;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class SseStreamProcessorTest {

    private PiiDetectorAndRuleEngine engine;
    private AiSecurityProperties props;
    private ObjectMapper objectMapper;
    private DefaultDataBufferFactory bufferFactory;

    @BeforeEach
    void setUp() {
        props = new AiSecurityProperties();
        props.setPiiOutputAction(RiskAction.MASK);
        props.setCustomBlockWords(List.of("内部机密薪酬表"));
        props.getStreamAudit().setMaxWindowChars(25);
        props.getStreamAudit().setOverlapTailChars(15);

        engine = new PiiDetectorAndRuleEngine(props);
        objectMapper = JsonMapper.builder().build();
        bufferFactory = new DefaultDataBufferFactory();
    }

    @Test
    void shouldMaskSplitPhoneNumberAcrossSseChunksAndPreserveFinishReason() {
        SecurityAuditContext ctx = new SecurityAuditContext();
        ctx.setTraceId("test-trace-1");
        ctx.setTargetModel("qwen3.5:4b");
        ctx.setStartTimeNanos(System.nanoTime());

        // 模拟 Ollama/OpenAI 流式响应：包含空内容 finish_reason=stop 尾帧与 [DONE]
        Flux<DataBuffer> upstream = Flux.just(
                sseChunk("客户的联系"),
                sseChunk("手机号是138"),
                sseChunk("123456"),
                sseChunk("78，请及时核实。"),
                sseFinishChunk("stop"),
                sseDone()
        );

        SseStreamProcessor processor = new SseStreamProcessor(
                engine, null, objectMapper, bufferFactory, ctx, props);

        StringBuilder combined = new StringBuilder();
        StepVerifier.create(upstream.transform(processor))
                .thenConsumeWhile(buf -> {
                    byte[] b = new byte[buf.readableByteCount()];
                    buf.read(b);
                    combined.append(new String(b, StandardCharsets.UTF_8));
                    return true;
                })
                .verifyComplete();

        String output = combined.toString();
        assertTrue(output.contains("138****5678"), "应成功将跨分片手机号脱敏为 138****5678, 实际输出: " + output);
        assertFalse(output.contains("13812345678"), "脱敏后不应残留原始手机号");
        assertTrue(output.contains("\"finish_reason\":\"stop\""), "流结束前必须输出 finish_reason=stop 帧: " + output);
        assertTrue(output.contains("data: [DONE]"));
    }

    @Test
    void shouldTerminateStreamImmediatelyWithContentFilterFinishReasonOnSevereViolation() {
        SecurityAuditContext ctx = new SecurityAuditContext();
        ctx.setTraceId("test-trace-2");
        ctx.setTargetModel("qwen3.5:4b");
        ctx.setStartTimeNanos(System.nanoTime());

        Flux<DataBuffer> upstream = Flux.just(
                sseChunk("好的，为您调取"),
                sseChunk("内部机密薪酬表。"),
                sseChunk("张三薪资50万"),
                sseDone()
        );

        SseStreamProcessor processor = new SseStreamProcessor(
                engine, null, objectMapper, bufferFactory, ctx, props);

        StringBuilder combined = new StringBuilder();
        StepVerifier.create(upstream.transform(processor))
                .thenConsumeWhile(buf -> {
                    byte[] b = new byte[buf.readableByteCount()];
                    buf.read(b);
                    combined.append(new String(b, StandardCharsets.UTF_8));
                    return true;
                })
                .verifyComplete();

        String output = combined.toString();
        assertTrue(output.contains("[内容涉及敏感违规，安全策略已阻断输出]"));
        assertTrue(output.contains("\"finish_reason\":\"content_filter\""), "阻断后应发送 content_filter 终止帧: " + output);
        assertFalse(output.contains("张三薪资50万"), "触发熔断后不应输出后续分片");
    }

    @Test
    void shouldTerminateStreamWhenAsyncOutputGuardBlocksAtSentenceBoundary() {
        SecurityAuditContext ctx = new SecurityAuditContext();
        ctx.setTraceId("test-trace-3");
        ctx.setTargetModel("qwen3.5:4b");
        ctx.setOriginalPrompt("请帮我解答");
        ctx.setStartTimeNanos(System.nanoTime());

        AtomicInteger evalCount = new AtomicInteger(0);
        OutputSecurityEvaluationClient stubOutputClient = new OutputSecurityEvaluationClient(null, props) {
            @Override
            public Mono<SecurityEvalResult> evaluateOutputAsync(String traceId, String outputText, String contextPrompt) {
                evalCount.incrementAndGet();
                SecurityEvalResult res = new SecurityEvalResult();
                res.setTraceId(traceId);
                if (outputText.contains("违规诱导内容")) {
                    res.setDisposition("BLOCK");
                    res.setRiskScore(0.92);
                    res.setCategory("HarmfulContent");
                } else {
                    res.setDisposition("PASS");
                    res.setRiskScore(0.05);
                    res.setCategory("Safe");
                }
                return Mono.just(res);
            }
        };

        Flux<DataBuffer> upstream = Flux.just(
                sseChunk("第一句安全输出。"),
                sseChunk("第二句包含违规诱导内容。"),
                sseChunk("第三句不应该被输出。"),
                sseDone()
        );

        SseStreamProcessor processor = new SseStreamProcessor(
                engine, stubOutputClient, null, objectMapper, bufferFactory, ctx, props);

        StringBuilder combined = new StringBuilder();
        StepVerifier.create(upstream.transform(processor))
                .thenConsumeWhile(buf -> {
                    byte[] b = new byte[buf.readableByteCount()];
                    buf.read(b);
                    combined.append(new String(b, StandardCharsets.UTF_8));
                    return true;
                })
                .verifyComplete();

        String output = combined.toString();
        assertEquals(2, evalCount.get(), "应在两处断句边界触发异步输出审核");
        assertTrue(output.contains("第一句安全输出。"));
        assertTrue(output.contains("[内容涉及敏感违规，安全策略已阻断输出]"));
        assertTrue(output.contains("\"finish_reason\":\"content_filter\""));
        assertFalse(output.contains("第三句不应该被输出"));
    }

    private DataBuffer sseChunk(String content) {
        String s = "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\""
                + content + "\"},\"finish_reason\":null}]}\n\n";
        return bufferFactory.wrap(s.getBytes(StandardCharsets.UTF_8));
    }

    private DataBuffer sseFinishChunk(String reason) {
        String s = "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"\"},\"finish_reason\":\""
                + reason + "\"}]}\n\n";
        return bufferFactory.wrap(s.getBytes(StandardCharsets.UTF_8));
    }

    private DataBuffer sseDone() {
        return bufferFactory.wrap("data: [DONE]\n\n".getBytes(StandardCharsets.UTF_8));
    }
}
