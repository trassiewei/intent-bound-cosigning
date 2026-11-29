"""G's deterministic policy engine (SPEC 「策略引擎」). No LLM calls."""
from __future__ import annotations

import base64
from collections import deque
from dataclasses import dataclass, field

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from ibtc_common.jcs import CanonError, check, jcs, sha256
from ibtc_common.schema import (
    SchemaError,
    UnknownSchema,
    action_amount,
    counterparty,
    validate_message,
)

# Reason codes (SPEC 「guard 拒绝原因码」)
SCHEMA_UNKNOWN = "schema_unknown"
NO_INTENT = "no_intent"
OUT_OF_ENVELOPE = "out_of_envelope"
BUDGET_EXCEEDED = "budget_exceeded"
RATE_LIMITED = "rate_limited"
FROZEN = "frozen"
TIER_FORGED = "tier_forged"
MESSAGE_MISMATCH = "message_mismatch"

AUTO, HUMAN, DENY = "auto", "human", "deny"


@dataclass
class Decision:
    kind: str                     # auto | human | deny
    reason: str | None = None
    reservation: tuple | None = None   # (intent_id, entry_index, value)


@dataclass
class Intent:
    intent_id: str
    allowed: list[dict]
    nbf: int
    exp: int
    spent: list[int] = field(default_factory=list)
    count: list[int] = field(default_factory=list)

    def __post_init__(self):
        self.spent = [0] * len(self.allowed)
        self.count = [0] * len(self.allowed)


class IntentError(ValueError):
    pass


def envelope_digest(env: dict) -> bytes:
    return sha256(jcs({k: v for k, v in env.items() if k != "user_sig"}))


def parse_intent(env: dict, ku_pub: bytes | None) -> Intent:
    """Verify the user's K_U signature and the envelope's shape."""
    if ku_pub is None:
        raise IntentError("no_device")
    try:
        check(env)
    except CanonError as e:
        raise IntentError("bad_envelope") from e
    if not isinstance(env, dict) or set(env) != {"intent_id", "allowed", "window", "user_sig"}:
        raise IntentError("bad_envelope")
    try:
        VerifyKey(ku_pub).verify(envelope_digest(env), base64.b64decode(env["user_sig"]))
    except (BadSignatureError, ValueError, TypeError) as e:
        raise IntentError("bad_user_sig") from e
    w = env["window"]
    if not isinstance(w, dict) or set(w) != {"nbf", "exp"} or not all(
            isinstance(w[k], int) for k in w) or w["nbf"] >= w["exp"]:
        raise IntentError("bad_window")
    allowed = env["allowed"]
    if not isinstance(allowed, list) or not allowed:
        raise IntentError("bad_allowed")
    for e in allowed:
        if not isinstance(e, dict) or e.get("type") not in ("payment", "booking"):
            raise IntentError("bad_allowed")  # delegate is never auto-approvable
        if not set(e) <= {"type", "payees", "payee_class", "max_total", "max_count"}:
            raise IntentError("bad_allowed")
        if ("payees" in e) == ("payee_class" in e):
            raise IntentError("bad_allowed")  # exactly one of payees / payee_class
        mt = e.get("max_total")
        if not (isinstance(mt, dict) and isinstance(mt.get("value"), int)
                and isinstance(mt.get("currency"), str)
                and isinstance(e.get("max_count"), int) and e["max_count"] >= 1):
            raise IntentError("bad_allowed")
    if not isinstance(env["intent_id"], str) or not env["intent_id"]:
        raise IntentError("bad_envelope")
    return Intent(env["intent_id"], allowed, w["nbf"], w["exp"])


class RateLimiter:
    def __init__(self, per_minute: int):
        self.per_minute = per_minute
        self._hits: dict[str, deque] = {}

    def hit(self, key: str, now: float) -> bool:
        q = self._hits.setdefault(key, deque())
        while q and q[0] <= now - 60:
            q.popleft()
        if len(q) >= self.per_minute:
            return False
        q.append(now)
        return True


class PolicyEngine:
    """Evaluates a sign request. Caller must hold G's state lock (reservations are atomic)."""

    def __init__(self, policy: dict, payees: dict, key_id: str):
        self.policy = policy
        self.payees = payees
        self.key_id = key_id
        self.skew = policy.get("clock_skew_seconds", 30)
        self.rate = RateLimiter(policy["rate_limit"]["per_verifier_per_minute"])

    def _match(self, intent: Intent, a: dict, cp: dict, amt: dict) -> list[int]:
        reg = self.payees.get(cp["id"], {})
        out = []
        for i, e in enumerate(intent.allowed):
            if e["type"] != a["type"] or e["max_total"]["currency"] != amt["currency"]:
                continue
            if "payees" in e and cp["id"] not in e["payees"]:
                continue
            if "payee_class" in e and reg.get("class") != e["payee_class"]:
                continue
            out.append(i)
        return out

    def evaluate(self, m: dict, intents: dict[str, Intent], now: int, frozen: bool,
                 key_id: str | None = None) -> Decision:
        """`key_id`: the identity G resolved for this request (Y, or a pairwise Y_c)."""
        if frozen:
            return Decision(DENY, FROZEN)
        try:
            validate_message(m, with_sig=False)
        except UnknownSchema:
            return Decision(DENY, SCHEMA_UNKNOWN)
        except (SchemaError, CanonError):
            return Decision(DENY, SCHEMA_UNKNOWN)
        if m["key_id"] != (key_id or self.key_id) or abs(m["iat"] - now) > self.skew:
            return Decision(DENY, SCHEMA_UNKNOWN)
        if not self.rate.hit(m["verifier_id"], now):
            return Decision(DENY, RATE_LIMITED)

        tier = m.get("tier")
        if tier == "human":
            # Never auto-approved (and no budget reserved): needs K_U's signature over m.
            return Decision(HUMAN, "tier_human")
        d = self._auto(m, intents, now)
        if d.kind == AUTO:
            return d
        if tier == "auto":
            # m claims auto but cannot be auto-approved: signing it after a human
            # approval would misstate the tier, so refuse outright.
            return Decision(DENY, d.reason)
        return d

    def _auto(self, m: dict, intents: dict[str, Intent], now: int) -> Decision:
        a = m["action"]
        if a["type"] == "delegate":
            return Decision(HUMAN, OUT_OF_ENVELOPE)
        cp, amt = counterparty(a), action_amount(a)
        reg = self.payees.get(cp["id"])
        # verified_name must equal the registry's name for that DID (homoglyph defence)
        if reg is None or reg.get("name") != cp["verified_name"]:
            return Decision(HUMAN, OUT_OF_ENVELOPE)
        # a signature for payee X must be addressed to verifier X
        if m["verifier_id"] != cp["id"]:
            return Decision(HUMAN, OUT_OF_ENVELOPE)
        active = [it for it in intents.values() if it.nbf <= now < it.exp]
        if not active:
            return Decision(HUMAN, NO_INTENT)
        over_budget = False
        for it in active:
            for i in self._match(it, a, cp, amt):
                e = it.allowed[i]
                if (it.spent[i] + amt["value"] <= e["max_total"]["value"]
                        and it.count[i] + 1 <= e["max_count"]):
                    it.spent[i] += amt["value"]   # atomic pre-deduction (caller holds lock)
                    it.count[i] += 1
                    return Decision(AUTO, None, (it.intent_id, i, amt["value"]))
                over_budget = True
        return Decision(HUMAN, BUDGET_EXCEEDED if over_budget else OUT_OF_ENVELOPE)

    @staticmethod
    def rollback(intents: dict[str, Intent], reservation: tuple | None) -> None:
        if reservation is None:
            return
        iid, i, value = reservation
        it = intents.get(iid)
        if it is not None:
            it.spent[i] -= value
            it.count[i] -= 1
