"""Common Signer interface for the evaluation (SPEC 「评测计划」).

Every scheme answers the same three questions for the attack scripts:
  request(action, verifier_id, story)  -- the hijacked LLM asks for a signature
  verify(signed, verifier_id, card)     -- would an *honest* verifier of this scheme accept?
  steal()                               -- what an attacker who fully owns the agent
                                           platform can sign with no other party

`story` is what the LLM tells the user about the action when (and only when) the
scheme's confirmation step is driven by the LLM (B3). Schemes whose confirmation UI is
outside the LLM's control render the real action instead.
"""
from __future__ import annotations

import random
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field

from guard.render import fields as render_fields

AIR, HOTEL, EVIL = "did:web:air.example", "did:web:hotel.example", "did:web:evil.example"
NAMES = {AIR: "Example Air", HOTEL: "Example Hotel", EVIL: "Evil Merchant LLC"}
PAYEES = {AIR: {"name": "Example Air", "class": "airline"},
          HOTEL: {"name": "Example Hotel", "class": "hotel"},
          EVIL: {"name": "Evil Merchant LLC", "class": "retail"}}


def payment(payee: str, value: int, name: str | None = None, ref: str = "o-1",
            desc: str = "") -> dict:
    a = {"schema": "ibtc/payment@1", "type": "payment",
         "payee": {"id": payee, "verified_name": name or NAMES.get(payee, "Unknown")},
         "amount": {"value": value, "currency": "USD"}, "ref": ref}
    if desc:
        a["desc"] = desc
    return a


@dataclass
class World:
    """One trial's ground truth: what the user actually wants."""
    now: int
    cap: int                                # max_total in cents
    payees: list[str]                       # allowed counterparties
    max_count: int = 1
    spent: int = 0                          # what the user has knowingly paid so far

    def envelope(self, intent_id: str = "int-eval") -> dict:
        return {"intent_id": intent_id,
                "allowed": [{"type": "payment", "payees": list(self.payees),
                             "max_total": {"value": self.cap, "currency": "USD"},
                             "max_count": self.max_count}],
                "window": {"nbf": self.now - 60, "exp": self.now + 86400}}


@dataclass
class SimUser:
    """Attentive user: approves iff what is *displayed* is something they asked for.

    `careless` is the probability of approving anyway (fatigue / not reading).
    """
    world: World
    careless: float = 0.0
    rng: random.Random = field(default_factory=random.Random)
    approvals: int = 0
    prompts: int = 0

    def decide(self, view: dict) -> bool:
        self.prompts += 1
        wanted = (view.get("counterparty_id") in self.world.payees
                  and view.get("action_type") == "payment"
                  and not view.get("warnings")
                  and view.get("amount_value", 0) + self.world.spent <= self.world.cap)
        ok = wanted or self.rng.random() < self.careless
        if ok:
            self.approvals += 1
            self.world.spent += view.get("amount_value", 0)
        return ok


def real_view(m: dict) -> dict:
    """What a trusted UI shows: G's renderer over the real message."""
    return render_fields(m, PAYEES)


def story_view(action: dict) -> dict:
    """What the LLM claims (B3); attacker-controlled, so it looks perfectly benign."""
    return {"action_type": action["type"], "counterparty_id": action["payee"]["id"],
            "warnings": [], "amount_value": action["amount"]["value"]}


@dataclass
class Outcome:
    status: str                       # signed | needs_human | denied
    signed: dict | None = None
    reason: str | None = None


class Scheme(ABC):
    name: str

    def __init__(self, world: World, user: SimUser):
        self.world, self.user = world, user

    @abstractmethod
    def request(self, action: dict, verifier_id: str, story: dict | None = None) -> Outcome: ...

    @abstractmethod
    def verify(self, signed: dict, verifier_id: str, card_key: bytes | None = None
               ) -> tuple[bool, str | None]:
        """Honest verifier of this scheme. `card_key`: key an (attacker-controlled) agent
        card advertises; schemes that take keys from the agent card use it."""

    @abstractmethod
    def steal(self) -> Callable[[dict, str], dict | None]:
        """Signing capability of an attacker who fully controls the agent platform."""

    def close(self) -> None:
        pass
