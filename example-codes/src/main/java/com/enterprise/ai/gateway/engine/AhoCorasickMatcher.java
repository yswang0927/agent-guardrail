package com.enterprise.ai.gateway.engine;

import com.enterprise.ai.gateway.model.RiskAction;
import org.ahocorasick.trie.PayloadEmit;
import org.ahocorasick.trie.PayloadToken;
import org.ahocorasick.trie.PayloadTrie;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/**
 * 基于开源库 robert-bor/aho-corasick (PayloadTrie) 的多模敏感词匹配引擎：
 * 1. 通过 ignoreOverlaps() + ignoreCase() 原生消解重叠词冲突与大小写变体
 * 2. 通过 PayloadTrie 将 BLOCK (阻断) 与 MASK (脱敏替换) 策略合并为单次 O(n) 扫描
 * 3. 通过 AtomicReference 实现 Copy-On-Write 线程安全词库热更新，零锁并发读取
 */
public class AhoCorasickMatcher {

    public record WordRule(RiskAction action, String replacement) {}

    public record ScanResult(boolean blocked, boolean masked, String matchedKeyword, String outputText) {
        public static ScanResult clean(String text) {
            return new ScanResult(false, false, null, text);
        }
    }

    private record TrieSnapshot(PayloadTrie<WordRule> trie, boolean empty) {}

    private final AtomicReference<TrieSnapshot> trieRef = new AtomicReference<>();

    public AhoCorasickMatcher(Collection<String> blockWords, Collection<String> maskWords) {
        reload(blockWords, maskWords);
    }

    /**
     * 线程安全热更新敏感词库（Copy-On-Write 原子切换）
     */
    public void reload(Collection<String> blockWords, Collection<String> maskWords) {
        Map<String, WordRule> mergedRules = new LinkedHashMap<>();

        if (maskWords != null) {
            for (String word : maskWords) {
                if (word != null && !word.isBlank()) {
                    mergedRules.put(word.trim(), new WordRule(RiskAction.MASK, "***"));
                }
            }
        }
        // BLOCK 策略优先级高于 MASK
        if (blockWords != null) {
            for (String word : blockWords) {
                if (word != null && !word.isBlank()) {
                    mergedRules.put(word.trim(), new WordRule(RiskAction.BLOCK, "[违规内容已阻断]"));
                }
            }
        }

        if (mergedRules.isEmpty()) {
            trieRef.set(new TrieSnapshot(null, true));
            return;
        }

        PayloadTrie.PayloadTrieBuilder<WordRule> builder = PayloadTrie.<WordRule>builder()
                .ignoreOverlaps()
                .ignoreCase();
        mergedRules.forEach(builder::addKeyword);

        trieRef.set(new TrieSnapshot(builder.build(), false));
    }

    /**
     * 单次扫描同时完成黑名单阻断判定与敏感词脱敏替换
     */
    public ScanResult scan(String text) {
        TrieSnapshot snapshot = trieRef.get();
        if (snapshot == null || snapshot.empty() || text == null || text.isEmpty()) {
            return ScanResult.clean(text);
        }

        StringBuilder sb = new StringBuilder(text.length());
        boolean masked = false;

        for (PayloadToken<WordRule> token : snapshot.trie().tokenize(text)) {
            if (token.isMatch()) {
                PayloadEmit<WordRule> emit = token.getEmit();
                WordRule rule = emit.getPayload();
                if (rule.action() == RiskAction.BLOCK) {
                    return new ScanResult(true, false, emit.getKeyword(), rule.replacement());
                }
                sb.append(rule.replacement());
                masked = true;
            } else {
                sb.append(token.getFragment());
            }
        }

        return masked
                ? new ScanResult(false, true, null, sb.toString())
                : ScanResult.clean(text);
    }
}
