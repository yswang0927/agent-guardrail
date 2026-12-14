import re
from typing import Tuple, List, Dict

class PIIMasker:
    """敏感信息（PII）规则与正则脱敏引擎"""
    def __init__(self):
        self.id_card_pattern = re.compile(r'(?<!\d)[1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)')
        self.phone_pattern = re.compile(r'(?<!\d)1[3-9]\d{9}(?!\d)')
        self.bank_card_pattern = re.compile(r'(?<!\d)[1-9]\d{15,18}(?!\d)')
        self.secret_pattern = re.compile(r'(?i)\b(?:sk-[a-zA-Z0-9]{20,}|ak-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,})\b')

    def mask_text(self, text: str) -> Tuple[str, List[Dict[str, str]]]:
        entities = []
        def id_repl(match):
            val = match.group(0)
            entities.append({"type": "ID_CARD", "value": val})
            return val[:6] + "********" + val[-4:]
        text = self.id_card_pattern.sub(id_repl, text)

        def phone_repl(match):
            val = match.group(0)
            entities.append({"type": "PHONE_NUMBER", "value": val})
            return val[:3] + "****" + val[-4:]
        text = self.phone_pattern.sub(phone_repl, text)

        def card_repl(match):
            val = match.group(0)
            entities.append({"type": "BANK_CARD", "value": val})
            return val[:6] + "******" + val[-4:]
        text = self.bank_card_pattern.sub(card_repl, text)

        def secret_repl(match):
            val = match.group(0)
            entities.append({"type": "API_SECRET", "value": val})
            return "[PROTECTED_KEY]"
        text = self.secret_pattern.sub(secret_repl, text)

        return text, entities
