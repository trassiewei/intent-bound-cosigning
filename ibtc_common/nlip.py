"""NLIP carriage for IBTC objects (SPEC 「NLIP 承载」, SP3).

Signed actions travel as a structured sub-message with subformat `ibtc-signed-action/1`.
Offers and quote requests use `ibtc-offer/1` and `ibtc-quote-request/1`.
"""
from __future__ import annotations

import httpx
from nlip_sdk.nlip import AllowedFormats, NLIP_Factory, NLIP_Message, NLIP_SubMessage

SIGNED_ACTION = "ibtc-signed-action/1"
OFFER = "ibtc-offer/1"
QUOTE_REQUEST = "ibtc-quote-request/1"
RESULT = "ibtc-result/1"


def message(text: str, parts: dict[str, dict] | None = None) -> NLIP_Message:
    m = NLIP_Factory.create_text(text)
    for subformat, content in (parts or {}).items():
        m.add_submessage(NLIP_SubMessage(format=AllowedFormats.structured,
                                         subformat=subformat, content=content, label="ibtc"))
    return m


def structured(msg: NLIP_Message, subformat: str) -> dict | None:
    for s in msg.submessages or []:
        if s.format == AllowedFormats.structured and s.subformat == subformat \
                and isinstance(s.content, dict):
            return s.content
    return None


def send(url: str, msg: NLIP_Message, client: httpx.Client | None = None) -> NLIP_Message:
    c = client or httpx.Client(timeout=10)
    r = c.post(url.rstrip("/") + "/nlip/", content=msg.to_json(),
               headers={"content-type": "application/json"})
    r.raise_for_status()
    return NLIP_Message.model_validate(r.json())
