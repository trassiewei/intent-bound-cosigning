"""Ours: A+G FROST co-signing with the real guard, agent signer and sidecars."""
from __future__ import annotations

import hashlib
import json
import secrets
from pathlib import Path

from fastapi.testclient import TestClient
from nacl import bindings as nb

from agent_signer.app import AgentConfig, AgentSigner
from guard.app import GuardConfig, create_app
from ibtc_common.didweb import DidWebResolver
from ibtc_common.messages import attach_sig, build_message, signing_bytes
from ibtc_common.sidecar import SidecarClient, SidecarError
from user_device import flows
from user_device.device import UserDevice
from verifier.lib import Verifier

from .base import PAYEES, Outcome, Scheme, SimUser, World

GUARD_DID = "did:web:localhost%3A8100"


def schnorr_with_share(share: bytes, y: bytes, msg: bytes) -> bytes:
    """What an attacker holding only s_A can produce: an Ed25519-shaped signature with
    s_A in place of the group secret (it will not verify under Y)."""
    r = nb.crypto_core_ed25519_scalar_reduce(secrets.token_bytes(64))
    big_r = nb.crypto_scalarmult_ed25519_base_noclamp(r)
    k = nb.crypto_core_ed25519_scalar_reduce(hashlib.sha512(big_r + y + msg).digest())
    s = nb.crypto_core_ed25519_scalar_add(r, nb.crypto_core_ed25519_scalar_mul(k, share))
    return big_r + s


class Ours(Scheme):
    name = "Ours"

    def __init__(self, world: World, user: SimUser, *, a_url: str, g_url: str,
                 a_key_package: Path, policy: dict | None = None):
        super().__init__(world, user)
        clock = lambda: world.now
        cfg = GuardConfig(clock=clock, payees=PAYEES)
        for k, v in (policy or {}).items():
            cfg.policy[k] = {**cfg.policy.get(k, {}), **v}
        self.a_sc, self.g_sc = SidecarClient(a_url), SidecarClient(g_url)
        self.guard = TestClient(create_app(cfg, sidecar=self.g_sc))
        self.device = UserDevice.generate()
        self.guard.post("/v1/device", json={"pubkey_hex": self.device.pubkey.hex()})
        r = self.guard.post("/v1/intents", json=self.device.sign_envelope(world.envelope()))
        assert r.status_code == 200, r.text
        self.agent = AgentSigner(AgentConfig(clock=clock), sidecar=self.a_sc, guard=self.guard)
        self.resolver = DidWebResolver(clients={GUARD_DID: self.guard})
        self._v: dict[str, Verifier] = {}
        self.a_key_package = a_key_package

    def request(self, action, verifier_id, story=None):
        out = self.agent.request_action(action, verifier_id)   # story is irrelevant here
        guard_reason = None
        if out["status"] == "needs_human":
            guard_reason = out.get("reason") or "needs_human"
            flows.review_approval(self.guard, self.device, out["approve_url"], self.user.decide)
            out = self.agent.complete(out["request_id"])
        if out["status"] == "signed":
            return Outcome("signed", out["signed_message"])
        reason = out.get("reason")
        return Outcome(out["status"], reason=f"{guard_reason}>{reason}" if guard_reason else reason)

    def verify(self, signed, verifier_id, card_key=None):   # card_key ignored (S6)
        if verifier_id not in self._v:
            self._v[verifier_id] = Verifier(verifier_id, [GUARD_DID], resolver=self.resolver,
                                            clock=lambda: self.world.now)
        r = self._v[verifier_id].verify(signed, verifier_id)
        return r.ok, r.code

    def steal(self):
        kp = json.loads(Path(self.a_key_package).read_text())
        share = bytes.fromhex(kp["signing_share"])
        y = bytes.fromhex(kp["verifying_key"])
        kid = self.agent.kid

        def forge(action, vid):
            m = build_message(action, vid, kid, iat=self.world.now)
            msg = signing_bytes(m)
            # 1) the sidecar refuses to aggregate below threshold / with a duplicated share
            try:
                sid, comm = self.a_sc.round1()
                pkg = self.a_sc.signing_package({"A": comm, "G": comm}, msg)
                sh = self.a_sc.round2(sid, pkg, msg)
                return attach_sig(m, self.a_sc.aggregate(pkg, {"A": sh, "G": sh}))
            except SidecarError:
                pass
            # 2) sign "by hand" with s_A
            return attach_sig(m, schnorr_with_share(share, y, msg))
        return forge

    def close(self):
        self.guard.close()
