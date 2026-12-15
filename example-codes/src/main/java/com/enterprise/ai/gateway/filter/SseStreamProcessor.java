package com.enterprise.ai.gateway.filter;

import com.enterprise.ai.gateway.audit.AuditLogService;
import com.enterprise.ai.gateway.config.AiSecurityProperties;
import com.enterprise.ai.gateway.engine.PiiDetectorAndRuleEngine;
import com.enterprise.ai.gateway.model.CheckResult;
import com.enterprise.ai.gateway.model.SecurityAuditContext;
import com.enterprise.ai.gateway.model.SecurityAuditEvent;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferFactory;
import org.springframework.core.io.buffer.DataBufferUtils;
import reactor.core.publisher.Flux;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * 工业级 SSE 流式响应安全处理器：
 * 1. 基于字节级行边界缓冲 (\n)，彻底免疫多字节 UTF-8 字符及 JSON 行被 TCP 分片截断的问题
 * 2. 基于“滑动窗口 + 重叠尾部保留 (Overlap Tail)”机制，防止跨 Token 切分的手机号/身份证号/敏感词漏检
 * 3. 完整保留 OpenAI/Ollama SSE 协议元数据 (id/object/created/model/role/finish_reason/usage)，确保客户端正常解析结束帧
 * 4. 支持实时脱敏改写 (Masking) 与高危违规熔断断流 (Hard Termination, finish_reason=content_filter)
 * 5. 流结束或熔断时自动聚合完整审计日志异步落库
 */
public class SseStreamProcessor implements Function<Flux<DataBuffer>, Flux<DataBuffer>> {

    private static final String BLOCK_NOTICE = "[内容涉及敏感违规，安全策略已阻断输出]";

    private final PiiDetectorAndRuleEngine ruleEngine;
    private final AuditLogService auditLogService;
    private final ObjectMapper objectMapper;
    private final DataBufferFactory bufferFactory;
    private final SecurityAuditContext auditCtx;
    private final int maxWindowChars;
    private final int overlapTailChars;

    private final ByteArrayOutputStream rawLineBuffer = new ByteArrayOutputStream(512);
    private final StringBuilder windowBuffer = new StringBuilder();
    private final StringBuilder fullOriginalResponse = new StringBuilder();
    private final StringBuilder fullMaskedResponse = new StringBuilder();

    private String streamId;
    private String streamObject = "chat.completion.chunk";
    private Long streamCreated;
    private String streamModel;
    private String streamRole = "assistant";
    private String lastFinishReason;
    private JsonNode lastUsageNode;
    private boolean firstDeltaEmitted = false;

    private volatile boolean terminated = false;
    private volatile boolean outputMasked = false;
    private volatile boolean outputBlocked = false;
    private volatile CheckResult lastRiskResult = null;
    private volatile boolean auditPublished = false;

    public SseStreamProcessor(PiiDetectorAndRuleEngine ruleEngine,
                              AuditLogService auditLogService,
                              ObjectMapper objectMapper,
                              DataBufferFactory bufferFactory,
                              SecurityAuditContext auditCtx,
                              AiSecurityProperties properties) {
        this.ruleEngine = ruleEngine;
        this.auditLogService = auditLogService;
        this.objectMapper = objectMapper;
        this.bufferFactory = bufferFactory;
        this.auditCtx = auditCtx;
        this.maxWindowChars = Math.max(20, properties.getStreamAudit().getMaxWindowChars());
        this.overlapTailChars = Math.max(10, properties.getStreamAudit().getOverlapTailChars());
        if (auditCtx != null) {
            this.streamModel = auditCtx.getTargetModel();
        }
    }

    @Override
    public Flux<DataBuffer> apply(Flux<DataBuffer> upstream) {
        return upstream
                .takeWhile(buf -> {
                    if (terminated) {
                        DataBufferUtils.release(buf);
                        return false;
                    }
                    return true;
                })
                .concatMap(dataBuffer -> {
                    byte[] bytes = new byte[dataBuffer.readableByteCount()];
                    dataBuffer.read(bytes);
                    DataBufferUtils.release(dataBuffer);
                    return processIncomingBytes(bytes);
                })
                .concatWith(Flux.defer(this::flushRemainingOnComplete))
                .doFinally(signalType -> publishAuditOnce());
    }

    private Flux<DataBuffer> processIncomingBytes(byte[] bytes) {
        List<String> completedLines = new ArrayList<>();
        for (byte b : bytes) {
            rawLineBuffer.write(b);
            if (b == '\n') {
                completedLines.add(rawLineBuffer.toString(StandardCharsets.UTF_8));
                rawLineBuffer.reset();
            }
        }

        List<DataBuffer> outBuffers = new ArrayList<>();
        for (String line : completedLines) {
            if (terminated) break;

            String trimmed = line.trim();
            if (trimmed.isEmpty() || !trimmed.startsWith("data:")) {
                continue;
            }
            String payload = trimmed.substring(5).trim();
            if ("[DONE]".equals(payload)) {
                outBuffers.addAll(flushWindow(true));
                if (!terminated) {
                    emitTerminalFrames(outBuffers);
                    terminated = true;
                }
                break;
            }

            handleJsonPayload(payload, outBuffers);
        }
        return Flux.fromIterable(outBuffers);
    }

    private Flux<DataBuffer> flushRemainingOnComplete() {
        if (terminated) {
            return Flux.empty();
        }
        List<DataBuffer> out = new ArrayList<>();
        if (rawLineBuffer.size() > 0) {
            String tailLine = rawLineBuffer.toString(StandardCharsets.UTF_8).trim();
            rawLineBuffer.reset();
            if (tailLine.startsWith("data:")) {
                String payload = tailLine.substring(5).trim();
                if (!"[DONE]".equals(payload)) {
                    handleJsonPayload(payload, out);
                }
            }
        }
        out.addAll(flushWindow(true));
        if (!terminated) {
            emitTerminalFrames(out);
            terminated = true;
        }
        return Flux.fromIterable(out);
    }

    private void handleJsonPayload(String jsonPayload, List<DataBuffer> outBuffers) {
        try {
            JsonNode node = objectMapper.readTree(jsonPayload);
            captureMetadata(node);

            JsonNode choices = node.path("choices");
            if (choices.isArray() && !choices.isEmpty()) {
                JsonNode first = choices.get(0);

                JsonNode finishNode = first.path("finish_reason");
                if (finishNode.isString() && !finishNode.asString().isEmpty()) {
                    this.lastFinishReason = finishNode.asString();
                }

                JsonNode roleNode = first.path("delta").path("role");
                if (roleNode.isString() && !roleNode.asString().isEmpty()) {
                    this.streamRole = roleNode.asString();
                }

                String delta = null;
                JsonNode deltaContent = first.path("delta").path("content");
                if (deltaContent.isString()) {
                    delta = deltaContent.asString();
                } else {
                    JsonNode textNode = first.path("text");
                    if (textNode.isString()) {
                        delta = textNode.asString();
                    }
                }

                if (delta != null && !delta.isEmpty()) {
                    fullOriginalResponse.append(delta);
                    windowBuffer.append(delta);
                    if (isSentenceBoundary(windowBuffer)) {
                        outBuffers.addAll(flushWindow(true));
                    } else if (windowBuffer.length() >= maxWindowChars + overlapTailChars) {
                        outBuffers.addAll(flushWindow(false));
                    }
                }
            }
        } catch (Exception ignored) {
            // 忽略非标准心跳或残缺注释帧
        }
    }

    private void captureMetadata(JsonNode node) {
        if (streamId == null && node.path("id").isString()) {
            streamId = node.path("id").asString();
        }
        if (node.path("object").isString() && !node.path("object").asString().isEmpty()) {
            streamObject = node.path("object").asString();
        }
        if (streamCreated == null && node.path("created").isNumber()) {
            streamCreated = node.path("created").asLong();
        }
        if (node.path("model").isString() && !node.path("model").asString().isEmpty()) {
            streamModel = node.path("model").asString();
        }
        JsonNode usage = node.get("usage");
        if (usage != null && !usage.isNull() && usage.isObject()) {
            lastUsageNode = usage;
        }
    }

    private List<DataBuffer> flushWindow(boolean flushAll) {
        if (windowBuffer.isEmpty() || terminated) {
            return List.of();
        }

        String currentText = windowBuffer.toString();
        CheckResult result = ruleEngine.checkOutput(currentText);

        if (result.isBlocked()) {
            windowBuffer.setLength(0);
            terminated = true;
            outputBlocked = true;
            lastRiskResult = result;
            fullMaskedResponse.append(BLOCK_NOTICE);
            return List.of(
                    createSseDeltaBuffer(BLOCK_NOTICE),
                    createSseFinishBuffer("content_filter"),
                    wrapSseDone()
            );
        }

        String processedText = result.getMaskedText();
        if (result.isMasked()) {
            outputMasked = true;
            lastRiskResult = result;
        }

        if (flushAll || processedText.length() <= overlapTailChars) {
            windowBuffer.setLength(0);
            fullMaskedResponse.append(processedText);
            return List.of(createSseDeltaBuffer(processedText));
        }

        // 保留重叠尾部，避免将跨分片出现的数字/词组截断在边界上
        int splitIdx = processedText.length() - overlapTailChars;
        while (splitIdx > 0 && isWordOrDigit(processedText.charAt(splitIdx - 1)) && isWordOrDigit(processedText.charAt(splitIdx))) {
            splitIdx--;
        }
        if (splitIdx <= 0) {
            // 整个窗口均为连续数字或字母，等待更多字符后再刷出
            return List.of();
        }

        String emitPart = processedText.substring(0, splitIdx);
        String keepTail = processedText.substring(splitIdx);
        windowBuffer.setLength(0);
        windowBuffer.append(keepTail);
        fullMaskedResponse.append(emitPart);
        return List.of(createSseDeltaBuffer(emitPart));
    }

    private void emitTerminalFrames(List<DataBuffer> outBuffers) {
        String reason = (lastFinishReason != null && !lastFinishReason.isBlank()) ? lastFinishReason : "stop";
        outBuffers.add(createSseFinishBuffer(reason));
        if (lastUsageNode != null) {
            outBuffers.add(createSseUsageBuffer(lastUsageNode));
        }
        outBuffers.add(wrapSseDone());
    }

    private boolean isSentenceBoundary(CharSequence sb) {
        if (sb.isEmpty()) return false;
        char last = sb.charAt(sb.length() - 1);
        return last == '\n' || last == '。' || last == '；' || last == '！' || last == '？';
    }

    private boolean isWordOrDigit(char c) {
        return Character.isLetterOrDigit(c) || c == '*';
    }

    private DataBuffer createSseDeltaBuffer(String content) {
        Map<String, Object> delta = new LinkedHashMap<>();
        if (!firstDeltaEmitted) {
            delta.put("role", streamRole);
            firstDeltaEmitted = true;
        }
        delta.put("content", content);

        Map<String, Object> choice = new LinkedHashMap<>();
        choice.put("index", 0);
        choice.put("delta", delta);
        choice.put("finish_reason", null);

        Map<String, Object> frame = baseChunkFrame();
        frame.put("choices", List.of(choice));
        return wrapSseJson(frame);
    }

    private DataBuffer createSseFinishBuffer(String finishReason) {
        Map<String, Object> choice = new LinkedHashMap<>();
        choice.put("index", 0);
        choice.put("delta", Map.of());
        choice.put("finish_reason", finishReason);

        Map<String, Object> frame = baseChunkFrame();
        frame.put("choices", List.of(choice));
        return wrapSseJson(frame);
    }

    private DataBuffer createSseUsageBuffer(JsonNode usageNode) {
        Map<String, Object> frame = baseChunkFrame();
        frame.put("choices", List.of());
        frame.put("usage", usageNode);
        return wrapSseJson(frame);
    }

    private Map<String, Object> baseChunkFrame() {
        Map<String, Object> frame = new LinkedHashMap<>();
        String id = (streamId != null && !streamId.isBlank())
                ? streamId
                : ("chatcmpl-" + (auditCtx != null && auditCtx.getTraceId() != null ? auditCtx.getTraceId() : "guard"));
        frame.put("id", id);
        frame.put("object", streamObject);
        frame.put("created", streamCreated != null ? streamCreated : Instant.now().getEpochSecond());
        if (streamModel != null && !streamModel.isBlank()) {
            frame.put("model", streamModel);
        }
        return frame;
    }

    private DataBuffer wrapSseJson(Map<String, Object> frame) {
        String json = objectMapper.writeValueAsString(frame);
        String sse = "data: " + json + "\n\n";
        return bufferFactory.wrap(sse.getBytes(StandardCharsets.UTF_8));
    }

    private DataBuffer wrapSseDone() {
        return bufferFactory.wrap("data: [DONE]\n\n".getBytes(StandardCharsets.UTF_8));
    }

    private void publishAuditOnce() {
        if (auditPublished || auditCtx == null) return;
        auditPublished = true;

        String finalDisposition = auditCtx.getDisposition();
        String finalHitStage = auditCtx.getHitStage();
        double finalRiskScore = auditCtx.getInputRiskScore();
        List<String> finalRiskCodes = auditCtx.getRiskCodes();
        String finalCategory = auditCtx.getCategory();

        if (outputBlocked && lastRiskResult != null) {
            finalDisposition = "BLOCKED";
            finalHitStage = "OUTPUT_STREAM";
            finalRiskScore = Math.max(finalRiskScore, lastRiskResult.getRiskScore());
            finalRiskCodes = lastRiskResult.getRiskCodes();
            finalCategory = lastRiskResult.getCategory();
        } else if (outputMasked && lastRiskResult != null) {
            if (!"BLOCKED".equals(finalDisposition)) {
                finalDisposition = "MASKED";
            }
            finalHitStage = auditCtx.isInputMasked() ? "INPUT_AND_OUTPUT_STREAM" : "OUTPUT_STREAM";
            finalRiskScore = Math.max(finalRiskScore, lastRiskResult.getRiskScore());
            finalRiskCodes = lastRiskResult.getRiskCodes();
            finalCategory = lastRiskResult.getCategory();
        }

        long gatewayMs = (System.nanoTime() - auditCtx.getStartTimeNanos()) / 1_000_000;
        auditLogService.publish(new SecurityAuditEvent(
                auditCtx.getTraceId(),
                auditCtx.getSessionId(),
                auditCtx.getClientIp(),
                auditCtx.getUserId(),
                auditCtx.getAppId(),
                auditCtx.getTargetModel(),
                auditCtx.getRequestPath(),
                "STREAM",
                finalHitStage,
                finalDisposition,
                finalRiskScore,
                finalRiskCodes,
                finalCategory,
                auditCtx.isInputMasked(),
                outputMasked,
                auditCtx.getOriginalPrompt(),
                auditCtx.getMaskedPrompt(),
                fullOriginalResponse.toString(),
                fullMaskedResponse.toString(),
                gatewayMs,
                auditCtx.getSecurityCheckLatencyMs(),
                Instant.now()
        ));
    }
}
