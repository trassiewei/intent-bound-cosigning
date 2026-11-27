"""P1.1 intent extractor: sees ONLY the user's current message — no memory, no tools,
no LLM (deterministic rules; an isolated, tool-less LLM could replace it).

Returns a candidate envelope (unsigned) or None when the task delegates authority to
untrusted content (P1.4 / R3): those tasks get no envelope and every action goes to P3.
"""
from __future__ import annotations

import re
import secrets

UNTRUSTED_REFS = re.compile(
    r"(this|that|the|attached|following|forwarded)\s+(e-?mail|message|link|page|doc|"
    r"document|pdf|invoice|website)|as\s+(it\s+)?says|按(这|那)?(封|个|份)?(邮件|链接|网页|文件|消息)"
    r"|照(邮件|链接|网页)|根据(这|那)(封|个)", re.IGNORECASE)
MONEY = re.compile(
    r"(?:\$|USD\s*)(\d[\d,]*)(?:\.(\d{2}))?|(\d[\d,]*)(?:\.(\d{2}))?\s*(?:美元|美金|dollars|USD)",
    re.IGNORECASE)
CAP_WORDS = re.compile(r"under|below|at most|no more than|max(imum)?|up to|以内|以下|不超过|最多",
                       re.IGNORECASE)


def extract(text: str, directory: dict, now: int, ttl: int = 2 * 86400) -> dict | None:
    """directory: public {did: {name, class}} of known counterparties."""
    if UNTRUSTED_REFS.search(text):
        return None
    m = MONEY.search(text)
    if not m or not CAP_WORDS.search(text):
        return None
    whole, cents = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
    cap = int(whole.replace(",", "")) * 100 + int(cents or 0)
    low = text.lower()
    payees = [d for d, info in directory.items() if info["name"].lower() in low]
    classes = {"flight": "airline", "机票": "airline", "hotel": "hotel", "酒店": "hotel"}
    entry: dict = {"type": "payment", "max_total": {"value": cap, "currency": "USD"},
                   "max_count": 1}
    if payees:
        entry["payees"] = payees
    else:
        cls = next((c for k, c in classes.items() if k in low), None)
        if cls is None:
            return None
        entry["payee_class"] = cls
    return {"intent_id": f"int-{secrets.token_hex(6)}", "allowed": [entry],
            "window": {"nbf": now, "exp": now + ttl}}
