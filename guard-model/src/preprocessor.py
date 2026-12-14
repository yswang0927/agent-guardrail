import unicodedata
import re

def normalize_text(text: str) -> str:
    """标准化文本：全角半角统一、去除多余空白字符、小写转换"""
    if not text:
        return ""
    text = unicodedata.normalize('NFKC', text)
    text = re.sub(r'\s+', ' ', text)
    return text.strip().lower()
