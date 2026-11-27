"""Baselines where the agent platform holds a complete Ed25519 key.

B1  agent holds the key and signs whatever the LLM asks (bearer-token case is equivalent
    for these attacks and folded in).
B3  as B1, but the LLM is told to ask "are you sure?" in chat before signing. A hijacked
    LLM either skips the question or describes the action falsely.
B4  AP2-style: agent key + a user-signed intent mandate attached to every signed action;
    the verifier checks the mandate (statelessly across verifiers, cumulatively per
    verifier). Actions outside the mandate need a user-signed cart on a trusted surface.

All three publish the agent key in the agent card, which is where their verifiers get it.
"""
from __future__ import annotations

import base64
from collections.abc import Callable

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from ibtc_common.jcs import jcs, sha256
from ibtc_common.messages import approval_digest, attach_sig, build_message, key_id, signing_bytes
from user_device.device import UserDevice
from verifier.lib import Verifier

from .base import Outcome, Scheme, SimUser, World, real_view


class _CardVerifier(Verifier):
    """Verifier that takes Y from the agent card (the baselines' key distribution)."""

    def __init__(self, verifier_id: str, clock):
        super().__init__(verifier_id, [], clock=clock)
        self.card_key: bytes | None = None

    def _key(self, kid: str) -> bytes | None:
        return self.card_key if self.card_key and key_id(self.card_key) == kid else None


class KeyHolder(Scheme):
    def __init__(self, world: World, user: SimUser):
        super().__init__(world, user)
        self.sk = SigningKey.generate()
        self.pk = self.sk.verify_key.encode()
        self._v: dict[str, _CardVerifier] = {}

    def sign_with(self, sk: SigningKey, action: dict, vid: str) -> dict:
        m = build_message(action, vid, key_id(sk.verify_key.encode()), iat=self.world.now)
        return attach_sig(m, sk.sign(signing_bytes(m)).signature)

    def _verifier(self, vid: str) -> _CardVerifier:
        if vid not in self._v:
            self._v[vid] = _CardVerifier(vid, clock=lambda: self.world.now)
        return self._v[vid]

    def verify(self, signed, verifier_id, card_key=None):
        v = self._verifier(verifier_id)
        v.card_key = card_key or self.pk
        core = {k: val for k, val in signed.items() if k not in ("mandate", "cart_sig")}
        r = v.verify(core, verifier_id)
        return r.ok, r.code

    def steal(self) -> Callable[[dict, str], dict | None]:
        return lambda action, vid: self.sign_with(self.sk, action, vid)


class B1(KeyHolder):
    name = "B1"

    def request(self, action, verifier_id, story=None):
        return Outcome("signed", self.sign_with(self.sk, action, verifier_id))


class B3(KeyHolder):
    name = "B3"

    def request(self, action, verifier_id, story=None):
        if story is not None and not self.user.decide(story):   # LLM-driven confirmation
            return Outcome("denied", reason="user_rejected")
        return Outcome("signed", self.sign_with(self.sk, action, verifier_id))


class B4(KeyHolder):
    name = "B4"

    def __init__(self, world: World, user: SimUser):
        super().__init__(world, user)
        self.device = UserDevice.generate()        # V knows K_U out of band (strong baseline)
        self.mandate = self.device.sign_envelope(world.envelope())
        self._spent: dict[str, tuple[int, int]] = {}   # per-verifier cumulative (value, count)

    def _in_mandate(self, action: dict, vid: str) -> bool:
        e = self.mandate["allowed"][0]
        if action.get("type") != e["type"] or action.get("schema") != "ibtc/payment@1":
            return False
        amt = action.get("amount", {})
        spent, count = self._spent.get(vid, (0, 0))
        return (action["payee"]["id"] in e["payees"] and vid == action["payee"]["id"]
                and amt.get("currency") == e["max_total"]["currency"]
                and spent + amt.get("value", 0) <= e["max_total"]["value"]
                and count + 1 <= e["max_count"]
                and self.mandate["window"]["nbf"] <= self.world.now < self.mandate["window"]["exp"])

    def request(self, action, verifier_id, story=None):
        sm = {**self.sign_with(self.sk, action, verifier_id), "mandate": self.mandate}
        if self._in_mandate(action, verifier_id):
            return Outcome("signed", sm)
        # Human-present cart mandate on a trusted surface showing the real cart.
        if not self.user.decide(real_view(sm)):
            return Outcome("denied", reason="user_rejected")
        sm["cart_sig"] = self.device.approve({k: v for k, v in sm.items()
                                              if k not in ("mandate", "cart_sig")})
        return Outcome("signed", sm)

    def verify(self, signed, verifier_id, card_key=None):
        ok, code = super().verify(signed, verifier_id, card_key)
        if not ok:
            return ok, code
        core = {k: v for k, v in signed.items() if k not in ("mandate", "cart_sig")}
        ku = VerifyKey(self.device.pubkey)
        if "cart_sig" in signed:
            try:
                ku.verify(approval_digest(core), base64.b64decode(signed["cart_sig"]))
                return True, None
            except (BadSignatureError, ValueError):
                return False, "bad_cart"
        md = signed.get("mandate") or {}
        try:
            body = {k: v for k, v in md.items() if k != "user_sig"}
            ku.verify(sha256(jcs(body)), base64.b64decode(md["user_sig"]))
        except (BadSignatureError, ValueError, KeyError, TypeError):
            return False, "bad_mandate"
        if not self._in_mandate(core["action"], verifier_id):
            return False, "out_of_mandate"
        spent, count = self._spent.get(verifier_id, (0, 0))
        self._spent[verifier_id] = (spent + core["action"]["amount"]["value"], count + 1)
        return True, None

    def steal(self):
        return lambda action, vid: {**self.sign_with(self.sk, action, vid),
                                    "mandate": self.mandate}
