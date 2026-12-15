package com.enterprise.ai.gateway.model;

import java.util.ArrayList;
import java.util.List;

/**
 * 贯穿 WebFlux 请求与响应生命周期的安全审计上下文，存放于 ServerWebExchange Attributes
 */
public class SecurityAuditContext {

    public static final String ATTR_KEY = "AI_SECURITY_AUDIT_CONTEXT";

    private String traceId;
    private String sessionId;
    private String clientIp;
    private String userId;
    private String appId;
    private String targetModel;
    private String requestPath;
    private String requestType = "NON_STREAM"; // STREAM or NON_STREAM
    private long startTimeNanos;
    private long securityCheckLatencyMs = 0L;

    private String originalPrompt;
    private String maskedPrompt;
    private boolean inputMasked = false;
    private double inputRiskScore = 0.0;
    private List<String> riskCodes = new ArrayList<>();
    private String category = "Safe";
    private String hitStage = "PASS";
    private String disposition = "PASS";

    public String getTraceId() { return traceId; }
    public void setTraceId(String traceId) { this.traceId = traceId; }
    public String getSessionId() { return sessionId; }
    public void setSessionId(String sessionId) { this.sessionId = sessionId; }
    public String getClientIp() { return clientIp; }
    public void setClientIp(String clientIp) { this.clientIp = clientIp; }
    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }
    public String getAppId() { return appId; }
    public void setAppId(String appId) { this.appId = appId; }
    public String getTargetModel() { return targetModel; }
    public void setTargetModel(String targetModel) { this.targetModel = targetModel; }
    public String getRequestPath() { return requestPath; }
    public void setRequestPath(String requestPath) { this.requestPath = requestPath; }
    public String getRequestType() { return requestType; }
    public void setRequestType(String requestType) { this.requestType = requestType; }
    public long getStartTimeNanos() { return startTimeNanos; }
    public void setStartTimeNanos(long startTimeNanos) { this.startTimeNanos = startTimeNanos; }
    public long getSecurityCheckLatencyMs() { return securityCheckLatencyMs; }
    public void setSecurityCheckLatencyMs(long securityCheckLatencyMs) { this.securityCheckLatencyMs = securityCheckLatencyMs; }
    public String getOriginalPrompt() { return originalPrompt; }
    public void setOriginalPrompt(String originalPrompt) { this.originalPrompt = originalPrompt; }
    public String getMaskedPrompt() { return maskedPrompt; }
    public void setMaskedPrompt(String maskedPrompt) { this.maskedPrompt = maskedPrompt; }
    public boolean isInputMasked() { return inputMasked; }
    public void setInputMasked(boolean inputMasked) { this.inputMasked = inputMasked; }
    public double getInputRiskScore() { return inputRiskScore; }
    public void setInputRiskScore(double inputRiskScore) { this.inputRiskScore = inputRiskScore; }
    public List<String> getRiskCodes() { return riskCodes; }
    public void setRiskCodes(List<String> riskCodes) { this.riskCodes = riskCodes; }
    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }
    public String getHitStage() { return hitStage; }
    public void setHitStage(String hitStage) { this.hitStage = hitStage; }
    public String getDisposition() { return disposition; }
    public void setDisposition(String disposition) { this.disposition = disposition; }
}
