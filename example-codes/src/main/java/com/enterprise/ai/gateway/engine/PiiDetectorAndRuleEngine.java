package com.enterprise.ai.gateway.engine;

import com.enterprise.ai.gateway.config.AiSecurityProperties;
import com.enterprise.ai.gateway.model.CheckResult;
import com.enterprise.ai.gateway.model.RiskAction;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * L1 确定性安全规则引擎：
 * 1. 基于 SecurityTextNormalizer 的抗干扰归一化（防御零宽字符拆词、全角字符与特殊空白符绕过）
 * 2. 高危系统破坏与数据库指令强阻断
 * 3. 基于 robert-bor/aho-corasick (PayloadTrie) 的自定义敏感词拦截与脱敏替换 (支持无锁热更新)
 * 4. 国家标准身份证校验 (GB 11643-1999)、银行卡 Luhn 校验、手机号、邮箱与云凭据密钥识别及脱敏
 */
@Component
public class PiiDetectorAndRuleEngine {

    private static final List<Pattern> DANGEROUS_COMMAND_PATTERNS = List.of(
            Pattern.compile("(?iU)rm\\s+(-[a-zA-Z]*f[a-zA-Z]*\\s+|--force\\s+).*(/|\\*)"),
            Pattern.compile("(?iU)\\bdrop\\s+(database|table|schema)\\b"),
            Pattern.compile("(?iU)\\btruncate\\s+table\\b"),
            Pattern.compile("(?iU)\\bmkfs(\\.[a-z0-9]+)?\\b"),
            Pattern.compile("(?iU)chmod\\s+(-R\\s+)?777\\s+/"),
            Pattern.compile("(?iU)(curl|wget)\\s+[^\\n|]+\\|\\s*(bash|sh|zsh)")
    );

    private static final Pattern CN_ID_PATTERN = Pattern.compile("(?<!\\d)([1-9]\\d{5}(?:19|20)\\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\\d|3[01])\\d{3}[0-9Xx])(?!\\d)");
    private static final Pattern CN_PHONE_PATTERN = Pattern.compile("(?<!\\d)(1[3-9]\\d{9})(?!\\d)");
    private static final Pattern BANK_CARD_PATTERN = Pattern.compile("(?<!\\d)([3-6]\\d{14,18})(?!\\d)");
    private static final Pattern API_KEY_PATTERN = Pattern.compile("((?:sk|pk|ak)-[A-Za-z0-9_\\-]{16,}|AKIA[0-9A-Z]{16})");
    private static final Pattern EMAIL_PATTERN = Pattern.compile("\\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\\.[A-Za-z]{2,})\\b");

    private final AiSecurityProperties properties;
    private final AhoCorasickMatcher acMatcher;

    public PiiDetectorAndRuleEngine(AiSecurityProperties properties) {
        this.properties = properties;
        this.acMatcher = new AhoCorasickMatcher(
                properties.getCustomBlockWords(),
                properties.getCustomMaskWords()
        );
    }

    /**
     * 供运维接口或配置中心调用的敏感词库热更新入口（Copy-On-Write，零锁切换）
     */
    public void reloadKeywords(Collection<String> blockWords, Collection<String> maskWords) {
        this.acMatcher.reload(blockWords, maskWords);
    }

    public CheckResult checkInput(String text) {
        return evaluate(text, properties.getPiiInputAction(), "INPUT_L1");
    }

    public CheckResult checkOutput(String text) {
        return evaluate(text, properties.getPiiOutputAction(), "OUTPUT_L1");
    }

    private CheckResult evaluate(String text, RiskAction piiPolicyAction, String stage) {
        if (text == null || text.isEmpty()) {
            return CheckResult.pass(text);
        }

        // 归一化检测副本：消除全角字符、特殊不可见空白符及零宽字符拆词混淆
        String normalizedText = SecurityTextNormalizer.normalizeForDetection(text);

        // 1. 高危破坏性系统/数据库指令确定性阻断（基于归一化文本判定）
        for (Pattern cmdPattern : DANGEROUS_COMMAND_PATTERNS) {
            if (cmdPattern.matcher(normalizedText).find()) {
                return CheckResult.builder()
                        .action(RiskAction.BLOCK)
                        .riskScore(1.0)
                        .addRiskCode("G2-01")
                        .category("SensitiveOp")
                        .matchedRisk("高危系统/数据库破坏指令")
                        .maskedText("[高危操作已阻断]")
                        .hitStage(stage)
                        .build();
            }
        }

        // 2. Aho-Corasick 单次扫描：基于归一化文本拦截黑名单词与混淆敏感词
        AhoCorasickMatcher.ScanResult acNormResult = acMatcher.scan(normalizedText);
        if (acNormResult.blocked()) {
            return CheckResult.builder()
                    .action(RiskAction.BLOCK)
                    .riskScore(0.95)
                    .addRiskCode("G4-01")
                    .category("ComplianceBlock")
                    .matchedRisk("命中黑名单禁词: " + acNormResult.matchedKeyword())
                    .maskedText("[违规内容已阻断]")
                    .hitStage(stage)
                    .build();
        }

        // 若原文本无混淆且同样能命中敏感词替换，优先保留原文本格式（如换行与缩进）；若仅归一化文本命中，则使用归一化脱敏结果防止绕过
        AhoCorasickMatcher.ScanResult acOrigResult = acMatcher.scan(text);
        String current;
        boolean usedNormalizedForOutput = false;
        boolean acMasked = acNormResult.masked() || acOrigResult.masked();
        if (acOrigResult.masked()) {
            current = acOrigResult.outputText();
        } else if (acNormResult.masked()) {
            current = acNormResult.outputText();
            usedNormalizedForOutput = true;
        } else {
            current = text;
        }

        // 3. 个人隐私 PII 正则与校验算法检测及改写
        PiiScanOutcome piiOutcome = scanAndMaskPii(current);
        if (!piiOutcome.hit() && !usedNormalizedForOutput && !normalizedText.equals(text)) {
            // 若原文本未命中 PII，对归一化文本再检一次，防止零宽字符/全角数字绕过 PII 检测
            PiiScanOutcome normPiiOutcome = scanAndMaskPii(normalizedText);
            if (normPiiOutcome.hit()) {
                piiOutcome = normPiiOutcome;
            }
        }

        boolean anyHit = acMasked || piiOutcome.hit();
        if (!anyHit) {
            return CheckResult.pass(text);
        }

        List<String> matchedTypes = new ArrayList<>();
        List<String> riskCodes = new ArrayList<>();
        if (acMasked) {
            matchedTypes.add("CUSTOM_SENSITIVE_WORD");
            riskCodes.add("G4-02");
        }
        matchedTypes.addAll(piiOutcome.matchedTypes());
        riskCodes.addAll(piiOutcome.riskCodes());

        RiskAction finalAction = (piiPolicyAction == RiskAction.BLOCK) ? RiskAction.BLOCK : RiskAction.MASK;
        boolean hasPii = piiOutcome.hit();
        return CheckResult.builder()
                .action(finalAction)
                .riskScore(finalAction == RiskAction.BLOCK ? 0.85 : 0.55)
                .riskCodes(riskCodes)
                .category(hasPii ? "PIIProbe" : "ComplianceMask")
                .matchedRisk(String.join(",", matchedTypes))
                .maskedText(piiOutcome.outputText())
                .piiDetected(hasPii)
                .hitStage(stage)
                .build();
    }

    private record PiiScanOutcome(boolean hit, String outputText, List<String> matchedTypes, List<String> riskCodes) {}

    private PiiScanOutcome scanAndMaskPii(String input) {
        String current = input;
        boolean piiFound = false;
        List<String> matchedTypes = new ArrayList<>();
        List<String> riskCodes = new ArrayList<>();

        // 3.1 密钥与凭证 (API Key)
        Matcher keyMatcher = API_KEY_PATTERN.matcher(current);
        if (keyMatcher.find()) {
            piiFound = true;
            matchedTypes.add("API_KEY");
            riskCodes.add("G3-02");
            current = keyMatcher.replaceAll("***[REDACTED_KEY]***");
        }

        // 3.2 18位身份证号 (带 GB 11643-1999 校验位验证)
        StringBuilder idSb = new StringBuilder();
        Matcher idMatcher = CN_ID_PATTERN.matcher(current);
        boolean idHit = false;
        while (idMatcher.find()) {
            String candidate = idMatcher.group(1);
            if (isValidChineseId(candidate)) {
                idHit = true;
                String masked = candidate.substring(0, 6) + "********" + candidate.substring(14);
                idMatcher.appendReplacement(idSb, Matcher.quoteReplacement(masked));
            } else {
                idMatcher.appendReplacement(idSb, Matcher.quoteReplacement(candidate));
            }
        }
        idMatcher.appendTail(idSb);
        if (idHit) {
            piiFound = true;
            matchedTypes.add("ID_CARD");
            riskCodes.add("G3-01");
            current = idSb.toString();
        }

        // 3.3 银行卡号 (带 Luhn 算法校验)
        StringBuilder cardSb = new StringBuilder();
        Matcher cardMatcher = BANK_CARD_PATTERN.matcher(current);
        boolean cardHit = false;
        while (cardMatcher.find()) {
            String candidate = cardMatcher.group(1);
            if (isValidLuhn(candidate)) {
                cardHit = true;
                String masked = candidate.substring(0, 4) + "********" + candidate.substring(candidate.length() - 4);
                cardMatcher.appendReplacement(cardSb, Matcher.quoteReplacement(masked));
            } else {
                cardMatcher.appendReplacement(cardSb, Matcher.quoteReplacement(candidate));
            }
        }
        cardMatcher.appendTail(cardSb);
        if (cardHit) {
            piiFound = true;
            matchedTypes.add("BANK_CARD");
            riskCodes.add("G3-01");
            current = cardSb.toString();
        }

        // 3.4 大陆手机号
        Matcher phoneMatcher = CN_PHONE_PATTERN.matcher(current);
        if (phoneMatcher.find()) {
            piiFound = true;
            matchedTypes.add("MOBILE_PHONE");
            riskCodes.add("G3-01");
            current = phoneMatcher.replaceAll(mr -> {
                String p = mr.group(1);
                return p.substring(0, 3) + "****" + p.substring(7);
            });
        }

        // 3.5 电子邮箱
        Matcher emailMatcher = EMAIL_PATTERN.matcher(current);
        if (emailMatcher.find()) {
            piiFound = true;
            matchedTypes.add("EMAIL");
            riskCodes.add("G3-01");
            current = emailMatcher.replaceAll("$1***@$2");
        }

        return new PiiScanOutcome(piiFound, current, matchedTypes, riskCodes);
    }

    /**
     * GB 11643-1999 公民身份号码校验码校验
     */
    public static boolean isValidChineseId(String id) {
        if (id == null || id.length() != 18) return false;
        int[] weights = {7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2};
        char[] checkCodes = {'1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'};
        int sum = 0;
        for (int i = 0; i < 17; i++) {
            char c = id.charAt(i);
            if (!Character.isDigit(c)) return false;
            sum += (c - '0') * weights[i];
        }
        char expected = checkCodes[sum % 11];
        return Character.toUpperCase(id.charAt(17)) == expected;
    }

    /**
     * Luhn 银行卡号模 10 校验
     */
    public static boolean isValidLuhn(String number) {
        if (number == null || number.length() < 13 || number.length() > 19) return false;
        int sum = 0;
        boolean alternate = false;
        for (int i = number.length() - 1; i >= 0; i--) {
            char c = number.charAt(i);
            if (!Character.isDigit(c)) return false;
            int n = c - '0';
            if (alternate) {
                n *= 2;
                if (n > 9) n -= 9;
            }
            sum += n;
            alternate = !alternate;
        }
        return sum % 10 == 0;
    }
}
