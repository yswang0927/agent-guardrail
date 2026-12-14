import os
import json
import numpy as np
import scipy.sparse as sp
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
import joblib
from src.preprocessor import normalize_text

DATA_PATH = os.path.join(os.path.dirname(__file__), "data", "train_dataset.json")
MODEL_DIR = os.path.join(os.path.dirname(__file__), "models")
os.makedirs(MODEL_DIR, exist_ok=True)

def train_and_export():
    print(f"[*] 正在从 {DATA_PATH} 加载训练语料...")
    with open(DATA_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    texts = [normalize_text(d["text"]) for d in data]
    y_binary = np.array([d["binary_label"] for d in data])
    y_category = np.array([d["category_label"] for d in data])

    print(f"[+] 语料加载完成: 总样本数 = {len(texts)}")
    print(f"    - 标签分布: 正常样本(0) = {sum(y_binary==0)}, 恶意样本(1) = {sum(y_binary==1)}")

    print("[*] 正在构建字符级 (1-4) n-gram 向量化器...")
    char_vec = TfidfVectorizer(
        analyzer='char',
        ngram_range=(1, 4),
        max_features=5000,
        sublinear_tf=True
    )
    X_char = char_vec.fit_transform(texts)

    print("[*] 正在构建词级 (1-2) n-gram 向量化器...")
    word_vec = TfidfVectorizer(
        analyzer='word',
        ngram_range=(1, 2),
        token_pattern=r'(?u)\b\w+\b',
        max_features=5000,
        sublinear_tf=True
    )
    X_word = word_vec.fit_transform(texts)

    X = sp.hstack([X_char, X_word], format='csr')
    print(f"[+] 特征矩阵构建完成: 维度 = {X.shape}")

    print("[*] 正在训练二分类安全护栏模型 (L2 Regularized Logistic Regression)...")
    clf_binary = LogisticRegression(
        C=2.0,
        max_iter=500,
        class_weight='balanced',
        solver='lbfgs',
        random_state=42
    )
    clf_binary.fit(X, y_binary)

    print("[*] 正在训练多分类意图分类器 (Multiclass Intent Classifier)...")
    clf_multi = LogisticRegression(
        C=2.0,
        max_iter=500,
        class_weight='balanced',
        solver='lbfgs',
        random_state=42
    )
    clf_multi.fit(X, y_category)

    print(f"[*] 正在将训练好的权重保存至 {MODEL_DIR} ...")
    joblib.dump(char_vec, os.path.join(MODEL_DIR, "char_vectorizer.joblib"))
    joblib.dump(word_vec, os.path.join(MODEL_DIR, "word_vectorizer.joblib"))
    joblib.dump(clf_binary, os.path.join(MODEL_DIR, "security_guard_binary.joblib"))
    joblib.dump(clf_multi, os.path.join(MODEL_DIR, "security_guard_multiclass.joblib"))
    print("[SUCCESS] 模型训练与导出全部完成！")

if __name__ == "__main__":
    train_and_export()
