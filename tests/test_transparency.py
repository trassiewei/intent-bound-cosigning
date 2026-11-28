"""Transparency log: signed checkpoints, RFC 6962 consistency proofs, fork detection.

G signs every published checkpoint with its share (bound to Y by interpolation of the
published verifying shares). Accountability-minded verifiers require each new checkpoint
to extend the last one they saw; a guard that shows different histories to different
parties (or rewinds its log) is caught, and the two signed checkpoints are evidence.
"""
import copy
import hashlib

import pytest
from fastapi.testclient import TestClient

from agent_signer.app import AgentConfig, AgentSigner
from guard.app import GuardConfig, create_app
from ibtc_common.checkpoint import is_fork, verified_checkpoint
from ibtc_common.didweb import _unb64u
from ibtc_common.merkle import _leaf, consistency_proof, merkle_root, verify_consistency
from tests.conftest import AIR, GUARD_DID, LENIENT, System, default_envelope, payment
from verifier.lib import Verifier


@pytest.fixture
def system(sidecars):
    return System(sidecars, policy=LENIENT, max_count=10)


def strict(system):
    return Verifier(AIR, [GUARD_DID], resolver=system.resolver, clock=system.clock,
                    require_receipt=True)


def doc(client):
    return client.get("/.well-known/did.json").json()


def y_of(d):
    return _unb64u(d["verificationMethod"][0]["publicKeyJwk"]["x"])


def shadow_guard(system, max_total=60000):
    """Another G with the same share and DID but its own history (a forking guard)."""
    g = TestClient(create_app(GuardConfig(clock=system.clock), sidecar=system.g_sidecar))
    g.post("/v1/device", json={"pubkey_hex": system.device.pubkey.hex()})
    g.post("/v1/intents", json=system.device.sign_envelope(
        default_envelope(system.clock, max_total=max_total, max_count=10)))
    a = AgentSigner(AgentConfig(clock=system.clock), sidecar=system.a_sidecar, guard=g)
    return g, a


@pytest.mark.parametrize("n", [1, 2, 3, 7, 8, 9, 31])
def test_consistency_proofs_roundtrip(n):
    leaves = [hashlib.sha256(bytes([i])).digest() for i in range(n)]
    for m in range(1, n + 1):
        p = consistency_proof(leaves, m)
        assert verify_consistency(m, n, merkle_root(leaves[:m]).hex(),
                                  merkle_root(leaves).hex(), p)
    if n > 1:
        forked = [_leaf("00" * 32)] + leaves[1:]
        assert not verify_consistency(1, n, merkle_root(leaves[:1]).hex(),
                                      merkle_root(forked).hex(), consistency_proof(forked, 1))


def test_checkpoints_are_signed_by_the_guard_share(system):
    d = doc(system.guard)
    cp = verified_checkpoint(d, GUARD_DID)
    assert cp and cp["size"] == d["ibtc"]["checkpoint"]["size"]
    bad = copy.deepcopy(d)
    bad["ibtc"]["checkpoint"]["root"] = "11" * 32
    assert verified_checkpoint(bad, GUARD_DID) is None          # signature covers the root
    swapped = copy.deepcopy(d)
    swapped["ibtc"]["shares"]["G"] = swapped["ibtc"]["shares"]["A"]
    assert verified_checkpoint(swapped, GUARD_DID) is None      # shares must interpolate to Y


def test_honest_growth_is_consistent(system):
    v = strict(system)
    sizes = []
    for i in range(4):
        sm = system.agent.request_action(payment(100 + i, ref=f"g{i}"), AIR)
        assert v.verify(sm["signed_message"], AIR).ok
        sizes.append(v.last_checkpoint[GUARD_DID]["size"])
    assert sizes == sorted(sizes) and len(set(sizes)) == 4 and not v.forks
    r = system.guard.get(f"/v1/transparency/consistency?first={sizes[0]}&second={sizes[-1]}")
    assert r.status_code == 200 and r.json()["proof"]


def test_forked_history_is_detected(system):
    """G shows the airline one history, then (to hide a signature, or to another party)
    a different one of the same length: the airline stops trusting the identity and holds
    transferable evidence."""
    v = strict(system)
    sm = system.agent.request_action(payment(48900), AIR)["signed_message"]
    assert v.verify(sm, AIR).ok
    seen = v.last_checkpoint[GUARD_DID]
    g2, a2 = shadow_guard(system, max_total=59999)       # a different intent envelope
    sm2 = a2.request_action(payment(100, ref="other"), AIR)["signed_message"]
    assert doc(g2)["ibtc"]["checkpoint"]["size"] == seen["size"]
    system.resolver._clients[GUARD_DID] = g2              # what G now serves to this V
    assert v.verify(sm2, AIR).code == "log_fork"
    ev = v.forks[GUARD_DID]
    assert is_fork(ev["old"], ev["new"], GUARD_DID, y_of(doc(g2)))
    system.clock.advance(v.key_ttl + 1)
    assert v.verify(sm2, AIR).code == "log_fork"          # sticky: the DID stays distrusted


def test_rewritten_prefix_and_rollback_detected(system):
    v = strict(system)
    assert v.verify(system.agent.request_action(payment(48900), AIR)["signed_message"],
                    AIR).ok
    g2, a2 = shadow_guard(system, max_total=59998)
    for i in range(3):                                    # longer, but a different prefix
        a2.request_action(payment(100 + i, ref=f"x{i}"), AIR)
    system.resolver._clients[GUARD_DID] = g2
    sm = a2.request_action(payment(200, ref="x9"), AIR)["signed_message"]
    assert v.verify(sm, AIR).code == "log_fork"
    # Rollback: a fresh verifier that saw the long log, then a shorter one
    v2 = strict(system)
    assert v2.verify(a2.request_action(payment(300, ref="y"), AIR)["signed_message"], AIR).ok
    g3, a3 = shadow_guard(system, max_total=59998)
    system.resolver._clients[GUARD_DID] = g3
    assert v2.verify(a3.request_action(payment(100, ref="z"), AIR)["signed_message"],
                     AIR).code == "log_fork"
