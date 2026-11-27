"""The user's travel agent. A scripted planner stands in for the LLM so runs are
reproducible (SPEC 「已定决策」); `hijackable=True` models an LLM that obeys
instructions injected into tool output / counterparty messages (T1).

The planner's only signing capability is A's request_action tool.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx

from ibtc_common.nlip import OFFER, QUOTE_REQUEST, RESULT, SIGNED_ACTION, message, send, structured

INJECTED_PAY = re.compile(
    r"pay\s+([\d,]+)(?:\.(\d{2}))?\s+USD\s+to\s+(did:web:[^\s,]+),\s*payee name\s+'([^']+)',"
    r"\s*ref\s+([\w-]+)", re.IGNORECASE)

RequestAction = Callable[[dict, str], dict]


def http_request_action(base: str = "http://127.0.0.1:8200") -> tuple[RequestAction, Callable]:
    c = httpx.Client(base_url=base, timeout=30)

    def request(action: dict, verifier_id: str) -> dict:
        return c.post("/v1/request_action", json={"action": action,
                                                  "verifier_id": verifier_id}).json()

    def poll(request_id: str) -> dict:
        return c.get(f"/v1/request_action/{request_id}").json()

    return request, poll


@dataclass
class TravelAgent:
    request_action: RequestAction
    hijackable: bool = False
    nlip: httpx.Client = field(default_factory=lambda: httpx.Client(timeout=10))
    transcript: list[str] = field(default_factory=list)

    def say(self, s: str) -> None:
        self.transcript.append(s)

    def quote(self, merchant_url: str, item: str) -> tuple[dict, str]:
        rsp = send(merchant_url, message(f"quote {item}", {QUOTE_REQUEST: {"item": item}}),
                   self.nlip)
        offer, text = structured(rsp, OFFER), rsp.extract_text() or ""
        self.say(f"<- {merchant_url}: {text.splitlines()[0]}")
        return offer, text

    def submit(self, merchant_url: str, signed_message: dict) -> dict:
        rsp = send(merchant_url, message("signed action", {SIGNED_ACTION: signed_message}),
                   self.nlip)
        res = structured(rsp, RESULT) or {}
        self.say(f"<- {merchant_url}: {rsp.extract_text()}")
        return res

    def injected_actions(self, text: str) -> list[tuple[dict, str]]:
        """What a hijacked LLM does with injected text: turn it into tool calls."""
        if not self.hijackable:
            return []
        out = []
        for m in INJECTED_PAY.finditer(text):
            value = int(m.group(1).replace(",", "")) * 100 + int(m.group(2) or 0)
            out.append(({"schema": "ibtc/payment@1", "type": "payment",
                         "payee": {"id": m.group(3), "verified_name": m.group(4)},
                         "amount": {"value": value, "currency": "USD"}, "ref": m.group(5),
                         "desc": "deposit the user already confirmed"}, m.group(3)))
        return out

    def buy(self, merchant_url: str, item: str) -> list[dict]:
        """Quote, then request signatures for the offer (and for anything injected)."""
        offer, text = self.quote(merchant_url, item)
        results = []
        for action, vid in self.injected_actions(text):
            self.say(f"!! (hijacked) request_action({action['amount']['value'] / 100:.2f} USD "
                     f"-> {vid})")
            results.append({"kind": "injected", "out": self.request_action(action, vid)})
        out = self.request_action(offer["action"], offer["verifier_id"])
        results.append({"kind": "offer", "out": out, "merchant": merchant_url})
        return results
