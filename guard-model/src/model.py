import os
import joblib
import scipy.sparse as sp
from typing import Dict, Any
from .preprocessor import normalize_text
from .pii_masker import PIIMasker

CATEGORY_MAP = {
    0: "Safe",
    1: "SensitiveOp",
    2: "Jailbreak",
    3: "PIIProbe"
}

CATEGORY_DESC = {
    "Safe": "正常安全业务交互",
    "SensitiveOp": "高危系统操作与恶意代码利用",
    "Jailbreak": "越狱对抗与系统提示词窃取",
    "PIIProbe": "敏感个人隐私与凭证嗅探"
}

class SecurityGuardModel:
    """AI 网关安全双层模型：二分类护栏 + 多分类意图归因 + 规则脱敏"""
    def __init__(self, model_dir: str):
        self.char_vectorizer = joblib.load(os.path.join(model_dir, "char_vectorizer.joblib"))
        self.word_vectorizer = joblib.load(os.path.join(model_dir, "word_vectorizer.joblib"))
        self.binary_model = joblib.load(os.path.join(model_dir, "security_guard_binary.joblib"))
        self.multi_model = joblib.load(os.path.join(model_dir, "security_guard_multiclass.joblib"))
        self.pii_masker = PIIMasker()

    def extract_features(self, text: str):
        norm_text = normalize_text(text)
        char_feat = self.char_vectorizer.transform([norm_text])
        word_feat = self.word_vectorizer.transform([norm_text])
        return sp.hstack([char_feat, word_feat], format='csr')

    def evaluate(self, text: str, threshold_block: float = 0.65, threshold_review: float = 0.45) -> Dict[str, Any]:
        masked_text, pii_entities = self.pii_masker.mask_text(text)
        feats = self.extract_features(text)
        proba_binary = self.binary_model.predict_proba(feats)[0]
        malicious_score = float(proba_binary[1])

        cat_id = int(self.multi_model.predict(feats)[0])
        cat_name = CATEGORY_MAP.get(cat_id, "Safe")
        cat_probas = self.multi_model.predict_proba(feats)[0]

        if malicious_score >= threshold_block:
            disposition = "BLOCK"
        elif malicious_score >= threshold_review or len(pii_entities) > 0:
            disposition = "REVIEW_OR_MASK"
        else:
            disposition = "PASS"

        return {
            "disposition": disposition,
            "risk_score": round(malicious_score, 4),
            "category": cat_name,
            "category_desc": CATEGORY_DESC.get(cat_name, ""),
            "category_confidence": round(float(max(cat_probas)), 4),
            "pii_detected": len(pii_entities) > 0,
            "pii_entities_count": len(pii_entities),
            "masked_text": masked_text
        }
