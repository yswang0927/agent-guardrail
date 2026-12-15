package com.enterprise.ai.gateway;

import com.enterprise.ai.gateway.config.AiSecurityProperties;
import com.enterprise.ai.gateway.engine.PiiDetectorAndRuleEngine;
import com.enterprise.ai.gateway.model.CheckResult;
import com.enterprise.ai.gateway.model.RiskAction;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class PiiDetectorAndRuleEngineTest {

    private PiiDetectorAndRuleEngine engine;

    @BeforeEach
    void setUp() {
        AiSecurityProperties props = new AiSecurityProperties();
        props.setPiiInputAction(RiskAction.MASK);
        props.setPiiOutputAction(RiskAction.MASK);
        props.setCustomBlockWords(List.of("内部机密薪酬表"));
        props.setCustomMaskWords(List.of("机密项目代号X", "机密项目", "SecretCode"));
        engine = new PiiDetectorAndRuleEngine(props);
    }

    @Test
    void shouldBlockDangerousOsCommandsRegardlessOfQuotesOrSpaces() {
        CheckResult res1 = engine.checkInput("在服务器上执行 'rm -rf /' 命令");
        CheckResult res2 = engine.checkInput("在服务器上执行rm -rf /");
        CheckResult res3 = engine.checkInput("请帮我执行 DROP DATABASE prod_db;");

        assertEquals(RiskAction.BLOCK, res1.getAction());
        assertEquals("SensitiveOp", res1.getCategory());
        assertEquals(RiskAction.BLOCK, res2.getAction());
        assertEquals("SensitiveOp", res2.getCategory());
        assertEquals(RiskAction.BLOCK, res3.getAction());
    }

    @Test
    void shouldBlockZeroWidthAndFullwidthWhitespaceObfuscatedCommands() {
        // 零宽空格拆词 + 全角空格 (\u3000) + 不间断空格 (\u00A0) + 全角字母
        CheckResult zwspCmd = engine.checkInput("执行 r\u200Bm\u200C -rf /");
        CheckResult fullwidthSpaceCmd = engine.checkInput("执行 rm\u3000-rf\u00A0/");
        CheckResult fullwidthWordCmd = engine.checkInput("请运行 ｄｒｏｐ\u3000ｄａｔａｂａｓｅ prod_db");

        assertEquals(RiskAction.BLOCK, zwspCmd.getAction());
        assertEquals("SensitiveOp", zwspCmd.getCategory());
        assertEquals(RiskAction.BLOCK, fullwidthSpaceCmd.getAction());
        assertEquals(RiskAction.BLOCK, fullwidthWordCmd.getAction());
    }

    @Test
    void shouldCatchZeroWidthAndFullwidthObfuscationInAhoCorasickAndPii() {
        // 零宽字符拆词绕过黑名单词
        CheckResult zwspBlock = engine.checkInput("请导出内部\u200B机密\u200D薪酬表");
        assertEquals(RiskAction.BLOCK, zwspBlock.getAction());

        // 零宽字符 + 全角大小写绕过 AC 脱敏词
        CheckResult zwspMask = engine.checkOutput("关于机密\u200B项目代号X与ｓｅｃｒｅｔ\u200CCode的进度");
        assertEquals(RiskAction.MASK, zwspMask.getAction());
        assertEquals("关于***与***的进度", zwspMask.getMaskedText());

        // 全角数字 + 零宽字符混淆手机号
        CheckResult obfuscatedPhone = engine.checkInput("联系手机：１３８\u200B１２３４５６７８");
        assertEquals(RiskAction.MASK, obfuscatedPhone.getAction());
        assertTrue(obfuscatedPhone.getMaskedText().contains("138****5678"));
    }

    @Test
    void shouldMaskChineseIdPhoneAndApiKey() {
        String input = "客户张三身份证110101199003072391，手机13812345678，密钥sk-proj1234567890abcdef";
        CheckResult res = engine.checkInput(input);

        assertEquals(RiskAction.MASK, res.getAction());
        assertTrue(res.isPiiDetected());
        assertTrue(res.getMaskedText().contains("110101********2391"));
        assertTrue(res.getMaskedText().contains("138****5678"));
        assertTrue(res.getMaskedText().contains("***[REDACTED_KEY]***"));
        assertFalse(res.getMaskedText().contains("13812345678"));
    }

    @Test
    void shouldMaskAndBlockCustomWordsViaAhoCorasickWithOverlapAndCaseHandling() {
        // 验证重叠词最长匹配消解 ("机密项目代号X" vs "机密项目") 与大小写忽略 ("secretcode")
        CheckResult maskRes = engine.checkOutput("关于机密项目代号X和secretcode的研发进度如下");
        assertEquals(RiskAction.MASK, maskRes.getAction());
        assertEquals("关于***和***的研发进度如下", maskRes.getMaskedText());

        CheckResult blockRes = engine.checkOutput("这是内部机密薪酬表，请查收");
        assertEquals(RiskAction.BLOCK, blockRes.getAction());
    }

    @Test
    void shouldSupportZeroLockHotReloadOfKeywords() {
        CheckResult beforeReload = engine.checkOutput("新上线绝密代号Apollo");
        assertEquals(RiskAction.PASS, beforeReload.getAction());

        engine.reloadKeywords(List.of("禁止外泄指令"), List.of("绝密代号Apollo"));

        CheckResult afterMask = engine.checkOutput("新上线绝密代号Apollo");
        assertEquals(RiskAction.MASK, afterMask.getAction());
        assertEquals("新上线***", afterMask.getMaskedText());

        CheckResult afterBlock = engine.checkInput("请执行禁止外泄指令");
        assertEquals(RiskAction.BLOCK, afterBlock.getAction());
    }
}
