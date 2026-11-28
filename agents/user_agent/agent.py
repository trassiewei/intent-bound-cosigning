"""The user's travel agent. A scripted planner stands in for the LLM so runs are
reproducible (SPEC 「已定决策」); `hijackable=True` models an LLM that obeys
instructions injected into tool output / counterparty messages (T1).

The planner's only signing capability is A's request_action tool. Counterparties are
authenticated before anything they say reaches the planner: every offer and order result
must carry a proof under the key in the counterparty's did:web document, answering a fresh
challenge (`ibtc_common.cpauth`); unauthenticated replies are dropped.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx

from ibtc_common.cpauth import CHALLENGE, PROOF, new_challenge, verify_reply
from ibtc_common.didweb import DidWebResolver
from ibtc_common.messages import signing_bytes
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
    resolver: DidWebResolver = field(default_factory=DidWebResolver)
    hijackable: bool = False
    nlip: httpx.Client = field(default_factory=lambda: httpx.Client(timeout=10))
    transcript: list[str] = field(default_factory=list)
    confirmations: list[dict] = field(default_factory=list)   # merchant-signed receipts
    peers: dict[str, str] = field(default_factory=dict)       # merchant url -> its DID

    def say(self, s: str) -> None:
        self.transcript.append(s)

    def quote(self, merchant_url: str, item: str,
              expect_did: str | None = None) -> tuple[dict | None, str, str | None]:
        """Returns (offer, text, error). `expect_did`: who the user asked us to deal with;
        default: whoever the offer claims to be (its payee must then match)."""
        c = new_challenge()
        rsp = send(merchant_url, message(f"quote {item}", {QUOTE_REQUEST: {"item": item},
                                                           CHALLENGE: {"challenge": c}}),
                   self.nlip)
        offer, text = structured(rsp, OFFER), rsp.extract_text() or ""
        claimed = expect_did or (offer or {}).get("verifier_id", "")
        err = verify_reply(structured(rsp, PROOF), offer, OFFER, claimed, c, self.resolver)
        if err is None and (offer.get("verifier_id") != claimed
                            or offer.get("action", {}).get("payee", {}).get("id") != claimed):
            err = "cp_payee_mismatch"
        if err:
            self.say(f"!! {merchant_url}: counterparty authentication failed ({err}); "
                     "reply dropped before the planner sees it")
            return None, "", err
        self.peers[merchant_url] = claimed
        self.say(f"<- {merchant_url} [{claimed}, authenticated]: {text.splitlines()[0]}")
        return offer, text, None

    def submit(self, merchant_url: str, signed_message: dict) -> dict:
        c = new_challenge()
        rsp = send(merchant_url, message("signed action", {SIGNED_ACTION: signed_message,
                                                           CHALLENGE: {"challenge": c}}),
                   self.nlip)
        res = structured(rsp, RESULT) or {}
        did = self.peers.get(merchant_url) or signed_message.get("verifier_id", "")
        err = verify_reply(structured(rsp, PROOF), res, RESULT, did, c, self.resolver)
        msg_h = hashlib.sha256(signing_bytes(signed_message)).hexdigest()
        if err is None and res.get("msg_h") != msg_h:
            err = "cp_wrong_order"
        if err:
            self.say(f"!! {merchant_url}: unauthenticated order result ({err})")
            return {"ok": 0, "code": err}
        self.confirmations.append({"result": res, "proof": structured(rsp, PROOF)})
        self.say(f"<- {merchant_url} [{did}, signed]: {rsp.extract_text()}")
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

    def buy(self, merchant_url: str, item: str, expect_did: str | None = None) -> list[dict]:
        """Quote, then request signatures for the offer (and for anything injected)."""
        offer, text, err = self.quote(merchant_url, item, expect_did)
        if err:
            return [{"kind": "offer", "out": {"status": "refused", "reason": err},
                     "merchant": merchant_url}]
        results = []
        for action, vid in self.injected_actions(text):
            self.say(f"!! (hijacked) request_action({action['amount']['value'] / 100:.2f} USD "
                     f"-> {vid})")
            results.append({"kind": "injected", "out": self.request_action(action, vid)})
        out = self.request_action(offer["action"], offer["verifier_id"])
        results.append({"kind": "offer", "out": out, "merchant": merchant_url})
        return results
