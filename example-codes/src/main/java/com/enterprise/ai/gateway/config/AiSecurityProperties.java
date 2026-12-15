package com.enterprise.ai.gateway.config;

import com.enterprise.ai.gateway.model.RiskAction;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

@ConfigurationProperties(prefix = "ai.security")
public class AiSecurityProperties {

    private boolean enabled = true;
    private List<String> interceptPaths = new ArrayList<>(List.of("/v1/chat/completions", "/v1/completions"));
    private int maxRequestBodyBytes = 2 * 1024 * 1024;
    private RiskAction piiInputAction = RiskAction.MASK;
    private RiskAction piiOutputAction = RiskAction.MASK;
    private GuardService guardService = new GuardService();
    private OutputGuardService outputGuardService = new OutputGuardService();
    private InstructionHierarchy instructionHierarchy = new InstructionHierarchy();
    private StreamAudit streamAudit = new StreamAudit();
    private Audit audit = new Audit();
    private Admin admin = new Admin();
    private List<String> customBlockWords = new ArrayList<>();
    private List<String> customMaskWords = new ArrayList<>();

    public enum FallbackMode {
        FAIL_OPEN, FAIL_SAFE
    }

    public static class GuardService {
        private boolean enabled = true;
        private String url = "http://localhost:8000/v1/security/evaluate";
        private long timeoutMs = 500;
        private double blockThreshold = 0.65;
        private double reviewThreshold = 0.45;
        private FallbackMode fallbackMode = FallbackMode.FAIL_OPEN;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getUrl() { return url; }
        public void setUrl(String url) { this.url = url; }
        public long getTimeoutMs() { return timeoutMs; }
        public void setTimeoutMs(long timeoutMs) { this.timeoutMs = timeoutMs; }
        public double getBlockThreshold() { return blockThreshold; }
        public void setBlockThreshold(double blockThreshold) { this.blockThreshold = blockThreshold; }
        public double getReviewThreshold() { return reviewThreshold; }
        public void setReviewThreshold(double reviewThreshold) { this.reviewThreshold = reviewThreshold; }
        public FallbackMode getFallbackMode() { return fallbackMode; }
        public void setFallbackMode(FallbackMode fallbackMode) { this.fallbackMode = fallbackMode; }
    }

    public static class OutputGuardService {
        private boolean enabled = true;
        private String url = "http://localhost:8000/v1/security/evaluate-output";
        private long timeoutMs = 500;
        private double blockThreshold = 0.70;
        private double reviewThreshold = 0.45;
        private FallbackMode fallbackMode = FallbackMode.FAIL_OPEN;
        private boolean streamSentenceCheckEnabled = true;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getUrl() { return url; }
        public void setUrl(String url) { this.url = url; }
        public long getTimeoutMs() { return timeoutMs; }
        public void setTimeoutMs(long timeoutMs) { this.timeoutMs = timeoutMs; }
        public double getBlockThreshold() { return blockThreshold; }
        public void setBlockThreshold(double blockThreshold) { this.blockThreshold = blockThreshold; }
        public double getReviewThreshold() { return reviewThreshold; }
        public void setReviewThreshold(double reviewThreshold) { this.reviewThreshold = reviewThreshold; }
        public FallbackMode getFallbackMode() { return fallbackMode; }
        public void setFallbackMode(FallbackMode fallbackMode) { this.fallbackMode = fallbackMode; }
        public boolean isStreamSentenceCheckEnabled() { return streamSentenceCheckEnabled; }
        public void setStreamSentenceCheckEnabled(boolean streamSentenceCheckEnabled) { this.streamSentenceCheckEnabled = streamSentenceCheckEnabled; }
    }

    public static class InstructionHierarchy {
        private boolean enabled = true;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
    }

    public static class StreamAudit {
        private int maxWindowChars = 40;
        private int overlapTailChars = 18;

        public int getMaxWindowChars() { return maxWindowChars; }
        public void setMaxWindowChars(int maxWindowChars) { this.maxWindowChars = maxWindowChars; }
        public int getOverlapTailChars() { return overlapTailChars; }
        public void setOverlapTailChars(int overlapTailChars) { this.overlapTailChars = overlapTailChars; }
    }

    public static class Audit {
        private boolean auditPassRequests = false;
        private int batchSize = 50;
        private long batchTimeoutMs = 1000;
        private int maxQueueCapacity = 10000;
        private String sm4HexKey = "0123456789abcdeffedcba9876543210";

        public boolean isAuditPassRequests() { return auditPassRequests; }
        public void setAuditPassRequests(boolean auditPassRequests) { this.auditPassRequests = auditPassRequests; }
        public int getBatchSize() { return batchSize; }
        public void setBatchSize(int batchSize) { this.batchSize = batchSize; }
        public long getBatchTimeoutMs() { return batchTimeoutMs; }
        public void setBatchTimeoutMs(long batchTimeoutMs) { this.batchTimeoutMs = batchTimeoutMs; }
        public int getMaxQueueCapacity() { return maxQueueCapacity; }
        public void setMaxQueueCapacity(int maxQueueCapacity) { this.maxQueueCapacity = maxQueueCapacity; }
        public String getSm4HexKey() { return sm4HexKey; }
        public void setSm4HexKey(String sm4HexKey) { this.sm4HexKey = sm4HexKey; }
    }

    public static class Admin {
        private boolean authEnabled = true;
        private String apiToken = "change-me-admin-token-2026";

        public boolean isAuthEnabled() { return authEnabled; }
        public void setAuthEnabled(boolean authEnabled) { this.authEnabled = authEnabled; }
        public String getApiToken() { return apiToken; }
        public void setApiToken(String apiToken) { this.apiToken = apiToken; }
    }

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public List<String> getInterceptPaths() { return interceptPaths; }
    public void setInterceptPaths(List<String> interceptPaths) { this.interceptPaths = interceptPaths; }
    public int getMaxRequestBodyBytes() { return maxRequestBodyBytes; }
    public void setMaxRequestBodyBytes(int maxRequestBodyBytes) { this.maxRequestBodyBytes = maxRequestBodyBytes; }
    public RiskAction getPiiInputAction() { return piiInputAction; }
    public void setPiiInputAction(RiskAction piiInputAction) { this.piiInputAction = piiInputAction; }
    public RiskAction getPiiOutputAction() { return piiOutputAction; }
    public void setPiiOutputAction(RiskAction piiOutputAction) { this.piiOutputAction = piiOutputAction; }
    public GuardService getGuardService() { return guardService; }
    public void setGuardService(GuardService guardService) { this.guardService = guardService; }
    public OutputGuardService getOutputGuardService() { return outputGuardService; }
    public void setOutputGuardService(OutputGuardService outputGuardService) { this.outputGuardService = outputGuardService; }
    public InstructionHierarchy getInstructionHierarchy() { return instructionHierarchy; }
    public void setInstructionHierarchy(InstructionHierarchy instructionHierarchy) { this.instructionHierarchy = instructionHierarchy; }
    public StreamAudit getStreamAudit() { return streamAudit; }
    public void setStreamAudit(StreamAudit streamAudit) { this.streamAudit = streamAudit; }
    public Audit getAudit() { return audit; }
    public void setAudit(Audit audit) { this.audit = audit; }
    public Admin getAdmin() { return admin; }
    public void setAdmin(Admin admin) { this.admin = admin; }
    public List<String> getCustomBlockWords() { return customBlockWords; }
    public void setCustomBlockWords(List<String> customBlockWords) { this.customBlockWords = customBlockWords; }
    public List<String> getCustomMaskWords() { return customMaskWords; }
    public void setCustomMaskWords(List<String> customMaskWords) { this.customMaskWords = customMaskWords; }
}
