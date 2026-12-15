package com.enterprise.ai.gateway;

import com.enterprise.ai.gateway.config.AiSecurityProperties;
import com.enterprise.ai.gateway.engine.PiiDetectorAndRuleEngine;
import com.enterprise.ai.gateway.filter.SseStreamProcessor;
import com.enterprise.ai.gateway.model.RiskAction;
import com.enterprise.ai.gateway.model.SecurityAuditContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import reactor.core.publisher.Flux;
import reactor.test.StepVerifier;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.nio.charset.StandardCharsets;
import java.util.List;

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
    void shouldMaskSplitPhoneNumberAcrossSseChunksAndEmitFinishReasonStop() {
        SecurityAuditContext ctx = new SecurityAuditContext();
        ctx.setTraceId("test-trace-1");
        ctx.setTargetModel("qwen3.5:4b");
        ctx.setStartTimeNanos(System.nanoTime());

        // 模拟 Ollama / OpenAI 兼容 SSE 流：手机号被拆分为多个分片，且末尾带 finish_reason=stop 空内容帧
        Flux<DataBuffer> upstream = Flux.just(
                sseChunk("客户的联系", null),
                sseChunk("手机号是138", null),
                sseChunk("123456", null),
                sseChunk("78，请及时核实。", null),
                sseChunk("", "stop"),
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
        assertTrue(output.contains("\"finish_reason\":\"stop\""), "流结束前必须包含 finish_reason: stop 帧, 实际输出: " + output);
        assertTrue(output.contains("\"object\":\"chat.completion.chunk\""));
        assertTrue(output.contains("\"model\":\"qwen3.5:4b\""));
        assertTrue(output.contains("data: [DONE]"));
    }

    @Test
    void shouldTerminateStreamImmediatelyOnSevereViolationWithContentFilterFinishReason() {
        SecurityAuditContext ctx = new SecurityAuditContext();
        ctx.setTraceId("test-trace-2");
        ctx.setTargetModel("qwen3.5:4b");
        ctx.setStartTimeNanos(System.nanoTime());

        Flux<DataBuffer> upstream = Flux.just(
                sseChunk("好的，为您调取", null),
                sseChunk("内部机密薪酬表。", null),
                sseChunk("张三薪资50万", null),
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
        assertTrue(output.contains("\"finish_reason\":\"content_filter\""), "阻断流必须返回 finish_reason: content_filter");
        assertTrue(output.contains("data: [DONE]"));
        assertFalse(output.contains("张三薪资50万"), "触发熔断后不应输出后续分片");
    }

    private DataBuffer sseChunk(String content, String finishReason) {
        String finishPart = finishReason == null ? "null" : "\"" + finishReason + "\"";
        String s = "data: {\"id\":\"chatcmpl-ollama-1\",\"object\":\"chat.completion.chunk\",\"created\":1765768982,"
                + "\"model\":\"qwen3.5:4b\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\""
                + content + "\"},\"finish_reason\":" + finishPart + "}]}\n\n";
        return bufferFactory.wrap(s.getBytes(StandardCharsets.UTF_8));
    }

    private DataBuffer sseDone() {
        return bufferFactory.wrap("data: [DONE]\n\n".getBytes(StandardCharsets.UTF_8));
    }
}
