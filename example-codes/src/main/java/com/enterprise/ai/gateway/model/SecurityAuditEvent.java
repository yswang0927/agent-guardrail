package com.enterprise.ai.gateway.model;

import java.time.Instant;
import java.util.List;

/**
 * 异步投递至审计中心的不可变审计事件
 */
public record SecurityAuditEvent(
        String traceId,
        String sessionId,
        String clientIp,
        String userId,
        String appId,
        String targetModel,
        String requestPath,
        String requestType,
        String hitStage,
        String disposition,
        double riskScore,
        List<String> riskCodes,
        String category,
        boolean inputMasked,
        boolean outputMasked,
        String originalPrompt,
        String maskedPrompt,
        String originalResponse,
        String maskedResponse,
        long gatewayLatencyMs,
        long securityLatencyMs,
        Instant createdAt
) {
}
