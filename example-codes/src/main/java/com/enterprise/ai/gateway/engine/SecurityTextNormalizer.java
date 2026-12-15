package com.enterprise.ai.gateway.engine;

import java.text.Normalizer;
import java.util.regex.Pattern;

/**
 * 安全检测文本归一化工具：
 * 1. NFKC 标准化：将全角字符（如 ｒｍ、ｄｒｏｐ）与兼容空格（\u3000、\u00A0 等）折叠为标准 ASCII
 * 2. 零宽与隐藏控制字符剥离：移除 \u200B-\u200F、\u202A-\u202E、\u2060-\u206F、\uFEFF、\u00AD 等拆词混淆字符
 * 3. Unicode 空白折叠：将各类不可见空白字符（等效于 Guava White_Space 集合）统一收敛为单个 ASCII 空格
 */
public final class SecurityTextNormalizer {

    private static final Pattern INVISIBLE_FORMAT_CHARS = Pattern.compile(
            "[\\u200B-\\u200F\\u202A-\\u202E\\u2060-\\u206F\\uFEFF\\u00AD]"
    );

    private static final Pattern UNICODE_WHITESPACE = Pattern.compile("(?U)\\s+");

    private SecurityTextNormalizer() {
    }

    public static String normalizeForDetection(String input) {
        if (input == null || input.isEmpty()) {
            return input;
        }
        String normalized = Normalizer.normalize(input, Normalizer.Form.NFKC);
        normalized = INVISIBLE_FORMAT_CHARS.matcher(normalized).replaceAll("");
        normalized = UNICODE_WHITESPACE.matcher(normalized).replaceAll(" ");
        return normalized;
    }
}
