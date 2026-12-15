package com.enterprise.ai.gateway.engine;

import com.enterprise.ai.gateway.config.AiSecurityProperties;
import com.enterprise.ai.gateway.model.SecurityEvalResult;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerConfig;
import io.github.resilience4j.reactor.circuitbreaker.operator.CircuitBreakerOperator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 输出侧 (Post-Filter) 异步安全模型检测客户端
 * 对接 Python /v1/security/evaluate-output 接口，集成 Resilience4j 断路器与 Fail-Open / Fail-Safe 逃生策略
 */
@Component
public class OutputSecurityEvaluationClient {

    private static final Logger log = LoggerFactory.getLogger(OutputSecurityEvaluationClient.class);

    private final WebClient securityGuardWebClient;
    private final AiSecurityProperties properties;
    private final CircuitBreaker circuitBreaker;

    public OutputSecurityEvaluationClient(@Qualifier("securityGuardWebClient") WebClient securityGuardWebClient,
                                          AiSecurityProperties properties) {
        this.securityGuardWebClient = securityGuardWebClient;
        this.properties = properties;

        CircuitBreakerConfig cbConfig = CircuitBreakerConfig.custom()
                .failureRateThreshold(30.0f)
                .slidingWindowSize(50)
                .minimumNumberOfCalls(10)
                .waitDurationInOpenState(Duration.ofSeconds(15))
                .permittedNumberOfCallsInHalfOpenState(5)
                .build();
        this.circuitBreaker = CircuitBreaker.of("ai-security-output-guard", cbConfig);
    }

    public Mono<SecurityEvalResult> evaluateOutputAsync(String traceId, String outputText, String contextPrompt) {
        AiSecurityProperties.OutputGuardService outCfg = properties.getOutputGuardService();
        if (!outCfg.isEnabled() || outputText == null || outputText.isBlank()) {
            SecurityEvalResult pass = new SecurityEvalResult();
            pass.setDisposition("PASS");
            pass.setCategory("Safe");
            return Mono.just(pass);
        }

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("trace_id", traceId);
        payload.put("prompt", outputText);
        if (contextPrompt != null && !contextPrompt.isBlank()) {
            payload.put("context_prompt", contextPrompt);
        }
        payload.put("block_threshold", outCfg.getBlockThreshold());
        payload.put("review_threshold", outCfg.getReviewThreshold());

        return securityGuardWebClient.post()
                .uri(outCfg.getUrl())
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(payload)
                .retrieve()
                .bodyToMono(SecurityEvalResult.class)
                .timeout(Duration.ofMillis(outCfg.getTimeoutMs()))
                .transformDeferred(CircuitBreakerOperator.of(circuitBreaker))
                .onErrorResume(ex -> {
                    log.warn("[AI-Guard Output-L2] 输出安全审核异常或熔断触发 (traceId={}), 启用逃生策略={}, 原因={}",
                            traceId, outCfg.getFallbackMode(), ex.getMessage());
                    if (outCfg.getFallbackMode() == AiSecurityProperties.FallbackMode.FAIL_SAFE) {
                        return Mono.just(SecurityEvalResult.failSafeBlock());
                    }
                    return Mono.just(SecurityEvalResult.failOpenPass());
                });
    }
}
