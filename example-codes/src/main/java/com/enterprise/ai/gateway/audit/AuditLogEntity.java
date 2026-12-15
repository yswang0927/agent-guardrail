package com.enterprise.ai.gateway.audit;

import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Table;

import java.time.Instant;

@Table("ai_security_audit_log")
public class AuditLogEntity {

    @Id
    private Long id;
    private String traceId;
    private String sessionId;
    private String clientIp;
    private String userId;
    private String appId;
    private String targetModel;
    private String requestPath;
    private String requestType;
    private String hitStage;
    private String disposition;
    private double riskScore;
    private String riskCodes;
    private String category;
    private boolean isInputMasked;
    private boolean isOutputMasked;
    private String promptMaskedSummary;
    private String originalPromptCipher;
    private String responseMaskedSummary;
    private String originalResponseCipher;
    private long gatewayLatencyMs;
    private long securityLatencyMs;
    private Instant createdAt;

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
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
    public String getHitStage() { return hitStage; }
    public void setHitStage(String hitStage) { this.hitStage = hitStage; }
    public String getDisposition() { return disposition; }
    public void setDisposition(String disposition) { this.disposition = disposition; }
    public double getRiskScore() { return riskScore; }
    public void setRiskScore(double riskScore) { this.riskScore = riskScore; }
    public String getRiskCodes() { return riskCodes; }
    public void setRiskCodes(String riskCodes) { this.riskCodes = riskCodes; }
    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }
    public boolean isInputMasked() { return isInputMasked; }
    public void setInputMasked(boolean inputMasked) { isInputMasked = inputMasked; }
    public boolean isOutputMasked() { return isOutputMasked; }
    public void setOutputMasked(boolean outputMasked) { isOutputMasked = outputMasked; }
    public String getPromptMaskedSummary() { return promptMaskedSummary; }
    public void setPromptMaskedSummary(String promptMaskedSummary) { this.promptMaskedSummary = promptMaskedSummary; }
    public String getOriginalPromptCipher() { return originalPromptCipher; }
    public void setOriginalPromptCipher(String originalPromptCipher) { this.originalPromptCipher = originalPromptCipher; }
    public String getResponseMaskedSummary() { return responseMaskedSummary; }
    public void setResponseMaskedSummary(String responseMaskedSummary) { this.responseMaskedSummary = responseMaskedSummary; }
    public String getOriginalResponseCipher() { return originalResponseCipher; }
    public void setOriginalResponseCipher(String originalResponseCipher) { this.originalResponseCipher = originalResponseCipher; }
    public long getGatewayLatencyMs() { return gatewayLatencyMs; }
    public void setGatewayLatencyMs(long gatewayLatencyMs) { this.gatewayLatencyMs = gatewayLatencyMs; }
    public long getSecurityLatencyMs() { return securityLatencyMs; }
    public void setSecurityLatencyMs(long securityLatencyMs) { this.securityLatencyMs = securityLatencyMs; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
