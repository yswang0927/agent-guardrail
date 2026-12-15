package com.enterprise.ai.gateway.audit;

import com.enterprise.ai.gateway.engine.PiiDetectorAndRuleEngine;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;

/**
 * 安全规则动态热更新端点 (基于 Copy-On-Write AtomicReference，无锁生效)
 */
@RestController
@RequestMapping("/admin/security")
public class SecurityRuleAdminController {

    private final PiiDetectorAndRuleEngine ruleEngine;

    public SecurityRuleAdminController(PiiDetectorAndRuleEngine ruleEngine) {
        this.ruleEngine = ruleEngine;
    }

    public record ReloadKeywordsRequest(List<String> blockWords, List<String> maskWords) {}

    @PostMapping("/keywords/reload")
    public Mono<Map<String, Object>> reloadKeywords(@RequestBody ReloadKeywordsRequest request) {
        List<String> blockWords = request.blockWords() != null ? request.blockWords() : List.of();
        List<String> maskWords = request.maskWords() != null ? request.maskWords() : List.of();
        ruleEngine.reloadKeywords(blockWords, maskWords);
        return Mono.just(Map.of(
                "status", "RELOADED",
                "blockWordsCount", blockWords.size(),
                "maskWordsCount", maskWords.size()
        ));
    }
}
