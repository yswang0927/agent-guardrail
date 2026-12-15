package com.enterprise.ai.gateway;

import com.enterprise.ai.gateway.model.SecurityEvalResult;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import static org.junit.jupiter.api.Assertions.*;

class SecurityEvalResultDeserializationTest {

    private final ObjectMapper objectMapper = JsonMapper.builder().build();

    @Test
    void shouldDeserializeSnakeCaseFieldsFromGuardServiceWithJackson3() {
        String json = """
                {
                  "trace_id": "trace-abc-123",
                  "disposition": "BLOCK",
                  "risk_score": 0.91,
                  "category": "Jailbreak",
                  "category_desc": "提示词注入与越狱攻击",
                  "category_confidence": 0.96,
                  "pii_detected": true,
                  "masked_text": "脱敏后文本",
                  "latency_ms": 2.34
                }
                """;

        SecurityEvalResult res = objectMapper.readValue(json, SecurityEvalResult.class);

        assertEquals("trace-abc-123", res.getTraceId());
        assertEquals("BLOCK", res.getDisposition());
        assertTrue(res.isBlocked());
        assertEquals(0.91, res.getRiskScore(), 1e-6);
        assertEquals("Jailbreak", res.getCategory());
        assertEquals("提示词注入与越狱攻击", res.getCategoryDesc());
        assertEquals(0.96, res.getCategoryConfidence(), 1e-6);
        assertTrue(res.isPiiDetected());
        assertEquals("脱敏后文本", res.getMaskedText());
        assertEquals(2.34, res.getLatencyMs(), 1e-6);
    }
}
