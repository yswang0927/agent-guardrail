package com.enterprise.ai.gateway.model;

import com.fasterxml.jackson.annotation.JsonProperty;
import tools.jackson.databind.PropertyNamingStrategies;
import tools.jackson.databind.annotation.JsonNaming;

import java.util.List;

/**
 * 对应 L2 安全小模型微服务 (server.py POST /v1/security/evaluate) 的返回体
 * 同时使用 Jackson 3 原生 @JsonNaming(SnakeCaseStrategy) 与 @JsonProperty，确保在 Spring Boot 4 / Jackson 3 下
 * snake_case 字段 (trace_id, risk_score, masked_text 等) 100% 准确反序列化。
 */
@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
public class SecurityEvalResult {

    @JsonProperty("trace_id")
    private String traceId;

    @JsonProperty("disposition")
    private String disposition; // PASS, REVIEW_OR_MASK, BLOCK, FAIL_OPEN

    @JsonProperty("risk_score")
    private double riskScore;

    @JsonProperty("category")
    private String category;

    @JsonProperty("category_desc")
    private String categoryDesc;

    @JsonProperty("category_confidence")
    private double categoryConfidence;

    @JsonProperty("pii_detected")
    private boolean piiDetected;

    @JsonProperty("masked_text")
    private String maskedText;

    @JsonProperty("latency_ms")
    private double latencyMs;

    private boolean failOpenTriggered;

    public static SecurityEvalResult failOpenPass() {
        SecurityEvalResult res = new SecurityEvalResult();
        res.setDisposition("FAIL_OPEN");
        res.setRiskScore(0.0);
        res.setCategory("Safe");
        res.setCategoryDesc("检测服务不可用，触发 Fail-Open 旁路放行");
        res.setFailOpenTriggered(true);
        return res;
    }

    public static SecurityEvalResult failSafeBlock() {
        SecurityEvalResult res = new SecurityEvalResult();
        res.setDisposition("BLOCK");
        res.setRiskScore(1.0);
        res.setCategory("SystemUnavailable");
        res.setCategoryDesc("检测服务不可用，触发 Fail-Safe 严格阻断");
        return res;
    }

    public boolean isBlocked() {
        return "BLOCK".equalsIgnoreCase(disposition);
    }

    public boolean isReviewOrMask() {
        return "REVIEW_OR_MASK".equalsIgnoreCase(disposition);
    }

    public List<String> toRiskCodes() {
        if ("Jailbreak".equalsIgnoreCase(category)) return List.of("G1-01");
        if ("SensitiveOp".equalsIgnoreCase(category)) return List.of("G2-01");
        if ("PIIProbe".equalsIgnoreCase(category)) return List.of("G3-01");
        if ("SystemUnavailable".equalsIgnoreCase(category)) return List.of("G0-99");
        return List.of("G1-00");
    }

    public String getTraceId() { return traceId; }
    public void setTraceId(String traceId) { this.traceId = traceId; }
    public String getDisposition() { return disposition; }
    public void setDisposition(String disposition) { this.disposition = disposition; }
    public double getRiskScore() { return riskScore; }
    public void setRiskScore(double riskScore) { this.riskScore = riskScore; }
    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }
    public String getCategoryDesc() { return categoryDesc; }
    public void setCategoryDesc(String categoryDesc) { this.categoryDesc = categoryDesc; }
    public double getCategoryConfidence() { return categoryConfidence; }
    public void setCategoryConfidence(double categoryConfidence) { this.categoryConfidence = categoryConfidence; }
    public boolean isPiiDetected() { return piiDetected; }
    public void setPiiDetected(boolean piiDetected) { this.piiDetected = piiDetected; }
    public String getMaskedText() { return maskedText; }
    public void setMaskedText(String maskedText) { this.maskedText = maskedText; }
    public double getLatencyMs() { return latencyMs; }
    public void setLatencyMs(double latencyMs) { this.latencyMs = latencyMs; }
    public boolean isFailOpenTriggered() { return failOpenTriggered; }
    public void setFailOpenTriggered(boolean failOpenTriggered) { this.failOpenTriggered = failOpenTriggered; }
}
