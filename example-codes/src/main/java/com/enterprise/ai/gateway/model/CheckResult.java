package com.enterprise.ai.gateway.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class CheckResult {

    private final RiskAction action;
    private final double riskScore;
    private final List<String> riskCodes;
    private final String category;
    private final String matchedRisk;
    private final String maskedText;
    private final boolean piiDetected;
    private final String hitStage;

    private CheckResult(Builder builder) {
        this.action = builder.action;
        this.riskScore = builder.riskScore;
        this.riskCodes = Collections.unmodifiableList(new ArrayList<>(builder.riskCodes));
        this.category = builder.category;
        this.matchedRisk = builder.matchedRisk;
        this.maskedText = builder.maskedText;
        this.piiDetected = builder.piiDetected;
        this.hitStage = builder.hitStage;
    }

    public static CheckResult pass(String originalText) {
        return new Builder()
                .action(RiskAction.PASS)
                .riskScore(0.0)
                .category("Safe")
                .maskedText(originalText)
                .hitStage("PASS")
                .build();
    }

    public boolean hasRisk() {
        return action != RiskAction.PASS;
    }

    public boolean isBlocked() {
        return action == RiskAction.BLOCK;
    }

    public boolean isMasked() {
        return action == RiskAction.MASK;
    }

    public RiskAction getAction() { return action; }
    public double getRiskScore() { return riskScore; }
    public List<String> getRiskCodes() { return riskCodes; }
    public String getCategory() { return category; }
    public String getMatchedRisk() { return matchedRisk; }
    public String getMaskedText() { return maskedText; }
    public boolean isPiiDetected() { return piiDetected; }
    public String getHitStage() { return hitStage; }

    public static Builder builder() {
        return new Builder();
    }

    public static class Builder {
        private RiskAction action = RiskAction.PASS;
        private double riskScore = 0.0;
        private List<String> riskCodes = new ArrayList<>();
        private String category = "Safe";
        private String matchedRisk = "";
        private String maskedText = "";
        private boolean piiDetected = false;
        private String hitStage = "PASS";

        public Builder action(RiskAction action) { this.action = action; return this; }
        public Builder riskScore(double riskScore) { this.riskScore = riskScore; return this; }
        public Builder riskCodes(List<String> riskCodes) {
            if (riskCodes != null) this.riskCodes = new ArrayList<>(riskCodes);
            return this;
        }
        public Builder addRiskCode(String code) { this.riskCodes.add(code); return this; }
        public Builder category(String category) { this.category = category; return this; }
        public Builder matchedRisk(String matchedRisk) { this.matchedRisk = matchedRisk; return this; }
        public Builder maskedText(String maskedText) { this.maskedText = maskedText; return this; }
        public Builder piiDetected(boolean piiDetected) { this.piiDetected = piiDetected; return this; }
        public Builder hitStage(String hitStage) { this.hitStage = hitStage; return this; }

        public CheckResult build() {
            return new CheckResult(this);
        }
    }
}
