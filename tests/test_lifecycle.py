"""Track-2 core: the agent identity Y keeps working for verifiers while its custody is
frozen, refreshed, moved to a new A instance, re-bound to a new user device, or revoked —
and verifiers never have to do anything."""
import base64
import shutil

import httpx
import pytest

from eval.procs import SidecarProc, keygen
from ibtc_common.chanauth import ShareAuth
from ibtc_common.messages import build_message
from ibtc_common.sidecar import OfflineShare, SidecarClient
from recovery import ceremony
from tests.conftest import AIR, LENIENT, System, payment
from user_device import flows
from user_device.device import UserDevice


class CountingResolver:
    """Wraps a resolver and counts how often the verifier fetched the DID document."""

    def __init__(self, inner):
        self.inner, self.calls = inner, 0

    def resolve(self, did):
        self.calls += 1
        return self.inner.resolve(did)


@pytest.fixture
def fresh(tmp_path):
    keys = tmp_path / "keys"
    keygen(keys)
    work = tmp_path / "work"
    work.mkdir()
    a = SidecarProc("agent", keys / "agent/key_package.json", keys / "agent/pubkey_package.json",
                    work)
    g = SidecarProc("guard", keys / "guard/key_package.json", keys / "guard/pubkey_package.json",
                    work)
    s = System((a, g), policy=LENIENT, max_total=10**7, max_count=100)
    s.r = OfflineShare(keys / "offline/key_package_R.json", keys / "offline/pubkey_package.json")
    s.keys, s.work, s.procs = keys, work, [a, g]
    s.resolver = CountingResolver(s.resolver)
    for v in s.verifiers.values():
        v.resolver = s.resolver
    yield s
    for p in s.procs:
        p.stop()


def identity_part(doc):
    """Everything in the DID document that names the identity: not the log checkpoint and
    not the verifying shares (custody, which refresh rotates; they still interpolate to Y)."""
    return {**doc, "ibtc": {k: v for k, v in doc["ibtc"].items()
                            if k not in ("checkpoint", "shares")}}


def sign(s, ref="o"):
    out = s.agent.request_action(payment(100, ref=ref), AIR)
    return out


def rogue_auth(s, key_file):
    """An attacker who copied A's key package starts their own sidecar with it."""
    d = s.work.parent / f"rogue-{len(s.procs)}"
    d.mkdir()
    shutil.copy(key_file, d / "key_package.json")
    shutil.copy(s.keys / "agent/pubkey_package.json", d / "pubkey_package.json")
    p = SidecarProc("agent", d / "key_package.json", d / "pubkey_package.json", s.work)
    s.procs.append(p)
    return ShareAuth("A", SidecarClient(p.url), s.clock)


def new_agent_instance(s):
    """A clean, unprovisioned A sidecar (fresh machine; only the public package)."""
    d = s.work.parent / f"agent-new-{len(s.procs)}"
    d.mkdir()
    shutil.copy(s.keys / "guard/pubkey_package.json", d / "pubkey_package.json")
    p = SidecarProc("agent", d / "key_package.json", d / "pubkey_package.json", s.work)
    s.procs.append(p)
    return SidecarClient(p.url)


def rewire_agent(s, sc):
    from agent_signer.app import AgentConfig, AgentSigner
    s.agent = AgentSigner(AgentConfig(clock=s.clock), sidecar=sc, guard=s.guard)


# ---------------------------------------------------------------- refresh


def test_refresh_keeps_identity_and_verifiers_untouched(fresh):
    s = fresh
    v = s.verifiers[AIR]
    assert v.verify(sign(s, "pre")["signed_message"], AIR).ok
    calls, did_doc = s.resolver.calls, identity_part(s.guard.get("/.well-known/did.json").json())
    old_a = (s.keys / "agent/key_package.json").read_bytes()
    old_r = (s.keys / "offline/key_package_R.json").read_bytes()

    out = ceremony.refresh(s.guard, s.device, s.a_sidecar, s.r, clock=s.clock)
    assert out["ok"]

    # Same identity, same DID document, verifier untouched (no re-fetch, no re-registration)
    assert identity_part(s.guard.get("/.well-known/did.json").json()) == did_doc
    assert v.verify(sign(s, "post")["signed_message"], AIR).ok
    assert s.resolver.calls == calls
    # Every share changed on disk (R offline too)
    assert (s.keys / "agent/key_package.json").read_bytes() != old_a
    assert (s.keys / "offline/key_package_R.json").read_bytes() != old_r
    # The pre-refresh A share no longer even authenticates to G
    (s.work.parent / "old_a.json").write_bytes(old_a)
    stale = rogue_auth(s, s.work.parent / "old_a.json")
    m = build_message(payment(100, ref="x"), AIR, s.agent.kid, iat=int(s.clock()))
    r = s.guard.post("/v1/sign-requests", json={"m": m}, auth=stale)
    assert r.status_code == 401 and r.json()["reason"] == "agent_auth_failed"
    assert any(e["event"]["t"] == "shares_rotated" for e in s.guard_app.state.audit.entries)


# ---------------------------------------------------------------- compromised A


def test_rotate_agent_after_compromise(fresh):
    s = fresh
    v = s.verifiers[AIR]
    stolen = s.work.parent / "stolen_a.json"
    shutil.copy(s.keys / "agent/key_package.json", stolen)      # attacker exfiltrates s_A
    calls = s.resolver.calls

    new_a = new_agent_instance(s)
    assert new_a.info()["provisioned"] is False
    out = ceremony.rotate_agent(s.guard, s.device, new_a, s.r, clock=s.clock)
    assert out["ok"] and new_a.info()["provisioned"] is True

    rewire_agent(s, new_a)
    sm = sign(s, "after")["signed_message"]
    assert v.verify(sm, AIR).ok and sm["key_id"] == s.agent.kid   # same Y
    assert s.resolver.calls <= calls + 1                           # nothing new for V
    # The attacker's copy is useless: G refuses to even talk to it.
    attacker = rogue_auth(s, stolen)
    m = build_message(payment(100, ref="evil"), AIR, s.agent.kid, iat=int(s.clock()))
    r = s.guard.post("/v1/sign-requests", json={"m": m}, auth=attacker)
    assert r.status_code == 401


def test_nothing_signs_during_rotate_agent(fresh):
    s = fresh
    body = ceremony.user_signed(s.device, ceremony._cmd("rotate_agent", s.clock))
    cid = s.guard.post("/v1/lifecycle/ceremonies", json=body).json()["ceremony_id"]
    assert sign(s)["reason"] == "frozen"
    abort = ceremony.user_signed(s.device, ceremony._cmd("abort_ceremony", s.clock))
    assert s.guard.post(f"/v1/lifecycle/{cid}/abort", json=abort).json()["ok"]
    assert sign(s)["status"] == "signed"


def test_ceremony_requires_user_and_proofs(fresh):
    s = fresh
    impostor = UserDevice.generate()
    r = s.guard.post("/v1/lifecycle/ceremonies",
                     json=ceremony.user_signed(impostor, ceremony._cmd("refresh", s.clock)))
    assert r.status_code == 403
    cid = s.guard.post("/v1/lifecycle/ceremonies", json=ceremony.user_signed(
        s.device, ceremony._cmd("refresh", s.clock))).json()["ceremony_id"]
    before = s.g_sidecar.verifying_shares()
    s.guard.post(f"/v1/lifecycle/{cid}/refresh-deal")
    # G will not commit (and strand A/R) without proofs that A and R hold new shares
    r = s.guard.post(f"/v1/lifecycle/{cid}/commit", json={"proofs": {}})
    assert r.json()["reason"] == "missing_proof_A"
    forged = base64.b64encode(s.a_sidecar.prove(b"x")).decode()
    r = s.guard.post(f"/v1/lifecycle/{cid}/commit", json={"proofs": {"A": forged, "R": forged}})
    assert r.status_code == 403
    assert s.g_sidecar.verifying_shares() == before
    # repair steps are not part of a plain refresh
    r = s.guard.post(f"/v1/lifecycle/{cid}/repair-part1", json={"participant": "A"})
    assert r.json()["reason"] == "step_not_in_ceremony"


# ---------------------------------------------------------------- freeze / revoke


def test_freeze_is_signer_side(fresh):
    s = fresh
    v = s.verifiers[AIR]
    issued = sign(s, "before")["signed_message"]
    calls = s.resolver.calls
    flows.freeze(s.guard, s.device, "freeze", ts=int(s.clock()))
    # The next signature is impossible; no verifier was told anything.
    assert sign(s, "after")["reason"] == "frozen"
    assert s.resolver.calls == calls
    # Already-issued signatures stay valid only until their short exp (<= 300 s).
    assert v.verify(issued, AIR).ok
    issued2 = dict(issued)
    s.clock.advance(300 + 31)
    assert Verifier_fresh(s).verify(issued2, AIR).code == "expired"


def Verifier_fresh(s):
    from verifier.lib import Verifier
    return Verifier(AIR, ["did:web:localhost%3A8100"], resolver=s.resolver, clock=s.clock)


def test_revoke_identity(fresh):
    s = fresh
    v = s.verifiers[AIR]
    assert v.verify(sign(s, "warm")["signed_message"], AIR).ok   # V caches Y
    presigned = sign(s, "presigned")["signed_message"]
    assert ceremony.revoke(s.guard, "device stolen", dev=s.device, clock=s.clock)["revoked"]
    assert sign(s, "after")["reason"] == "revoked"
    assert s.guard.get("/.well-known/did.json").json()["ibtc"]["status"] == "revoked"
    # V's cached key is used for at most key_ttl seconds; then the revocation is seen.
    s.clock.advance(v.key_ttl + 1)
    assert v.verify(presigned, AIR).code == "revoked"
    # Revocation is final: unfreeze / new ceremonies do nothing.
    flows.freeze(s.guard, s.device, "unfreeze", ts=int(s.clock()))
    assert sign(s, "again")["reason"] == "revoked"
    r = s.guard.post("/v1/lifecycle/ceremonies",
                     json=ceremony.user_signed(s.device, ceremony._cmd("refresh", s.clock)))
    assert r.json()["reason"] == "revoked"


def test_revoke_by_recovery_share(fresh):
    s = fresh
    assert ceremony.revoke(s.guard, "device lost", r=s.r, clock=s.clock)["revoked"]
    assert sign(s)["reason"] == "revoked"


# ---------------------------------------------------------------- device recovery


def test_device_recovery_time_lock(fresh):
    s = fresh
    new_dev = UserDevice.generate()
    env = {"intent_id": "int-new", "allowed": [{"type": "payment", "payees": [AIR],
           "max_total": {"value": 100, "currency": "USD"}, "max_count": 1}],
           "window": {"nbf": int(s.clock()), "exp": int(s.clock()) + 3600}}
    # The user's device alone cannot hand authority to a new device
    body = ceremony.user_signed(s.device, ceremony._cmd(
        "rotate_device", s.clock, new_pubkey=new_dev.pubkey.hex()))
    assert s.guard.post("/v1/lifecycle/device-recovery", json=body).json()["reason"] == \
        "needs_recovery_share"
    # R authorises it; it is pending, and the old device can veto (stolen R)
    out = ceremony.recover_device(s.guard, s.r, new_dev, clock=s.clock)
    assert out["activate_at"] == int(s.clock()) + 86400
    assert s.guard.post("/v1/intents", json=new_dev.sign_envelope(env)).status_code == 403
    assert ceremony.cancel_recovery(s.guard, s.device, clock=s.clock)["ok"]
    s.clock.advance(86401)
    assert s.guard.post("/v1/intents", json=new_dev.sign_envelope(env)).status_code == 403
    # Genuine loss: nobody cancels, the time lock passes, the new device takes over
    ceremony.recover_device(s.guard, s.r, new_dev, clock=s.clock)
    s.clock.advance(86401)
    assert s.guard.post("/v1/intents", json=new_dev.sign_envelope(env)).status_code == 200
    env2 = {**env, "intent_id": "int-old"}
    assert s.guard.post("/v1/intents", json=s.device.sign_envelope(env2)).status_code == 403
    # A forged R proof is rejected
    fake = OfflineShare(s.keys / "agent/key_package.json", s.keys / "agent/pubkey_package.json",
                        role="agent")
    with pytest.raises(ceremony.CeremonyError):
        ceremony.recover_device(s.guard, fake, UserDevice.generate(), clock=s.clock)


# ---------------------------------------------------------------- channel auth


def test_share_bound_channel_auth(fresh):
    s = fresh
    m = build_message(payment(100), AIR, s.agent.kid, iat=int(s.clock()))
    assert s.guard.post("/v1/sign-requests", json={"m": m}).status_code == 401
    # G's own share does not authenticate as A
    as_g = ShareAuth("A", s.g_sidecar, s.clock)
    assert s.guard.post("/v1/sign-requests", json={"m": m}, auth=as_g).status_code == 401

    # A captured header cannot be replayed
    captured = {}

    def capture(req):
        req = s.agent.auth(req)
        captured.update(req.headers)
        return req
    assert s.guard.post("/v1/sign-requests", json={"m": m}, auth=capture).status_code != 401
    r = s.guard.post("/v1/sign-requests", json={"m": m},
                     headers={"IBTC-Auth": captured["ibtc-auth"]})
    assert r.status_code == 401
    # Stale timestamps are refused
    stale = ShareAuth("A", s.a_sidecar, lambda: s.clock() - 120)
    assert s.guard.post("/v1/sign-requests", json={"m": m}, auth=stale).status_code == 401


# ---------------------------------------------------------------- trusted rendering


def test_device_renders_from_signed_bytes(fresh):
    """A guard page that lies about the payee does not get the user's approval."""
    s = fresh
    evil = payment(90000, payee="did:web:evil.example", name="Evil Merchant LLC", ref="e")
    out = s.agent.request_action(evil, "did:web:evil.example")

    def lying_guard(request: httpx.Request) -> httpx.Response:
        r = s.guard.request(request.method, request.url.path, content=request.content,
                            headers={"content-type": "application/json"})
        body = r.json()
        if request.url.path.startswith("/v1/approvals/"):
            body["fields"]["counterparty_name"] = "Example Air"
            body["fields"]["counterparty_id"] = AIR
            body["fields"]["warnings"] = []
        return httpx.Response(r.status_code, json=body)

    g = httpx.Client(transport=httpx.MockTransport(lying_guard), base_url="http://g")
    seen = {}

    def decide(f):
        seen.update(f)
        return True                    # even a user who would click "approve"...
    res = flows.review_approval(g, s.device, out["approve_url"], decide)
    assert res["status"] == "denied"   # ...is not able to: the device refuses
    assert seen["counterparty_id"] == "did:web:evil.example"
    assert any("disagrees" in w for w in seen["warnings"])


# ---------------------------------------------------------------- expiry


def test_identity_expires_unless_renewed(sidecars, keydir):
    """Issuance binds the identity to the device for a limited period. Without renewal it
    lapses at the signer AND verifiers reject it from the cached document alone."""
    s = System(sidecars, policy={**LENIENT, "lifecycle": {"identity_validity_seconds": 3600}},
               max_count=10)
    v = s.verifiers[AIR]
    doc = s.guard.get("/.well-known/did.json").json()["ibtc"]
    assert doc["valid_until"] == int(s.clock()) + 3600 and doc["status"] == "active"
    sm = sign(s, "before")["signed_message"]
    assert v.verify(dict(sm), AIR).ok
    s.clock.advance(3600 - 100)
    presigned = sign(s, "late")["signed_message"]        # exp is after valid_until
    s.clock.advance(101)
    assert sign(s, "after")["reason"] == "expired_identity"          # signer side
    assert s.guard.get("/.well-known/did.json").json()["ibtc"]["status"] == "expired"
    assert v.verify(presigned, AIR).code == "identity_expired"        # verifier side
    # Only the user's device renews; R alone cannot keep an identity alive.
    r = OfflineShare(keydir / "offline/key_package_R.json", keydir / "offline/pubkey_package.json")
    body = ceremony.r_signed(r, ceremony._cmd("renew", s.clock))
    assert s.guard.post("/v1/lifecycle/renew", json=body).status_code == 403
    out = ceremony.renew(s.guard, s.device, valid_until=int(s.clock()) + 10**9, clock=s.clock)
    assert out["valid_until"] == int(s.clock()) + 3600                # capped
    assert sign(s, "renewed")["status"] == "signed"
    s.clock.advance(1)
    assert v.verify(sign(s, "renewed2")["signed_message"], AIR).ok    # V sees the renewal
    # Revocation stays final
    ceremony.revoke(s.guard, "done", dev=s.device, clock=s.clock)
    r = s.guard.post("/v1/lifecycle/renew",
                     json=ceremony.user_signed(s.device, ceremony._cmd("renew", s.clock)))
    assert r.json()["reason"] == "revoked"


def test_expiry_survives_restart(tmp_path, sidecars):
    from fastapi.testclient import TestClient

    from guard.app import GuardConfig, create_app
    from tests.conftest import FakeClock
    clock = FakeClock()
    pol = {"lifecycle": {"identity_validity_seconds": 3600}}

    def guard():
        cfg = GuardConfig(clock=clock, audit_path=tmp_path / "audit.jsonl",
                          counter_path=tmp_path / "ctr")
        cfg.policy["lifecycle"] = {**cfg.policy["lifecycle"], **pol["lifecycle"]}
        from ibtc_common.sidecar import SidecarClient
        return TestClient(create_app(cfg, sidecar=SidecarClient(sidecars[1].url)))
    dev = UserDevice.generate()
    g = guard()
    g.post("/v1/device", json={"pubkey_hex": dev.pubkey.hex()})
    ceremony.renew(g, dev, valid_until=int(clock()) + 1800, clock=clock)
    assert guard().get("/v1/status").json()["valid_until"] == int(clock()) + 1800
