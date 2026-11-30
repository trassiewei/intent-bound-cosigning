"""Privacy by default, accountability on dispute.

Counterparties never see the intent; the user's guard publishes only a Merkle root; a
verifier may demand a receipt that the user's guard logged the signature; in a dispute
the user discloses one signature's records to an arbiter, who decides without trusting G.
"""
import copy
import hashlib
import json

from fastapi.testclient import TestClient

from agent_signer.app import AgentConfig, AgentSigner
from arbiter.judge import judge
from guard.app import GuardConfig, create_app
from ibtc_common.messages import signing_bytes
from recovery import ceremony
from tests.conftest import AIR, EVIL, GUARD_DID, payment
from user_device import flows
from verifier.lib import Verifier


def strict(system, did=AIR):
    return Verifier(did, [GUARD_DID], resolver=system.resolver, clock=system.clock,
                    require_receipt=True)


def dispute(system, sm):
    msg_h = hashlib.sha256(signing_bytes(sm)).hexdigest()
    body = ceremony.user_signed(system.device, ceremony._cmd("dispute", system.clock,
                                                             msg_h=msg_h))
    return system.guard.post("/v1/disputes", json=body)


def checkpoint_from_did(system):
    return system.guard.get("/.well-known/did.json").json()["ibtc"]["checkpoint"]


def test_receipts_and_checkpoints_reveal_no_intent(system):
    sm = system.agent.request_action(payment(48900), AIR)["signed_message"]
    assert strict(system).verify(sm, AIR).ok
    msg_h = hashlib.sha256(signing_bytes(sm)).hexdigest()
    rc = system.guard.get(f"/v1/receipts/{msg_h}").json()
    assert set(rc["entry"]["event"]) == {"t", "rid", "msg_h"}
    doc = system.guard.get("/.well-known/did.json").json()
    assert set(doc["ibtc"]["checkpoint"]) == {"size", "root", "sig"}
    # Nothing a counterparty can see mentions the 600.00 USD cap or the allowlist.
    visible = json.dumps([sm, rc, doc])
    assert "60000" not in visible and "max_total" not in visible


def test_strict_verifier_rejects_signature_missing_from_users_log(system):
    """A valid Y signature produced outside the user's guard log (A+R bypassing G, or a G
    that hides what it signed) is caught by verifiers that ask for a receipt."""
    shadow_cfg = GuardConfig(clock=system.clock)
    shadow = TestClient(create_app(shadow_cfg, sidecar=system.g_sidecar))
    shadow.post("/v1/device", json={"pubkey_hex": system.device.pubkey.hex()})
    from tests.conftest import default_envelope
    shadow.post("/v1/intents", json=system.device.sign_envelope(default_envelope(system.clock)))
    outsider = AgentSigner(AgentConfig(clock=system.clock), sidecar=system.a_sidecar,
                           guard=shadow)
    sm = outsider.request_action(payment(100, ref="side"), AIR)["signed_message"]
    lenient = Verifier(AIR, [GUARD_DID], resolver=system.resolver, clock=system.clock)
    assert lenient.verify(dict(sm), AIR).ok              # a valid signature under Y...
    assert strict(system).verify(sm, AIR).code == "no_receipt"   # ...but not accountable


def test_dispute_in_envelope_purchase(system):
    sm = system.agent.request_action(payment(48900), AIR)["signed_message"]
    r = dispute(system, sm)
    assert r.status_code == 200
    bundle = r.json()["bundle"]
    cp = checkpoint_from_did(system)          # obtained independently by the arbiter
    assert judge(bundle, sm, cp) == ("authorized_by_intent", "within intent int-01")
    stale = {"size": cp["size"] - 1, "root": "00" * 32}
    assert judge(bundle, sm, stale)[0] == "invalid_evidence"
    # Only this signature's records were disclosed
    kinds = sorted(rec["entry"]["event"]["t"] for rec in bundle["records"])
    assert kinds == ["device", "intent", "reserve", "signed"]
    # A different action (e.g. the merchant claims a higher amount) is not covered
    other = copy.deepcopy(sm)
    other["action"]["amount"]["value"] = 59000
    assert judge(bundle, other, cp)[0] == "invalid_evidence"
    # Tampering with any disclosed record is detected
    forged = copy.deepcopy(bundle)
    for rec in forged["records"]:
        if rec["entry"]["event"]["t"] == "intent":
            rec["entry"]["event"]["allowed"][0]["max_total"]["value"] = 10**9
    assert judge(forged, sm, cp)[0] == "invalid_evidence"


def test_dispute_human_approved_and_unapproved(system):
    out = system.agent.request_action(payment(90000, payee=EVIL, name="Evil Merchant LLC",
                                              ref="h"), EVIL)
    flows.review_approval(system.guard, system.device, out["approve_url"], lambda f: True)
    sm = system.agent.complete(out["request_id"])["signed_message"]
    bundle = dispute(system, sm).json()["bundle"]
    assert judge(bundle, sm, checkpoint_from_did(system)) == (
        "approved_by_user", "user-device signature over this exact action")


def test_dispute_needs_the_user(system):
    sm = system.agent.request_action(payment(48900), AIR)["signed_message"]
    msg_h = hashlib.sha256(signing_bytes(sm)).hexdigest()
    from user_device.device import UserDevice
    body = ceremony.user_signed(UserDevice.generate(),
                                ceremony._cmd("dispute", system.clock, msg_h=msg_h))
    assert system.guard.post("/v1/disputes", json=body).status_code == 403


def test_arbiter_pins_the_users_device_key(system):
    """A guard that logged a device key of its own cannot win a dispute for it."""
    from user_device.device import UserDevice
    sm = system.agent.request_action(payment(48900), AIR)["signed_message"]
    bundle = dispute(system, sm).json()["bundle"]
    cp = checkpoint_from_did(system)
    assert judge(bundle, sm, cp, device=system.device.pubkey)[0] == "authorized_by_intent"
    other = UserDevice.generate().pubkey
    assert judge(bundle, sm, cp, device=other)[0] == "invalid_evidence"


def test_arbiter_checks_payee_class_against_registry(sidecars):
    """An entry that allows a payee *class* covers a payee only if the registry says so."""
    from tests.conftest import LENIENT, System
    s = System(sidecars, with_intent=False, policy=LENIENT)
    env = {"intent_id": "int-cls", "window": {"nbf": int(s.clock()) - 100,
                                              "exp": int(s.clock()) + 3600},
           "allowed": [{"type": "payment", "payee_class": "airline",
                        "max_total": {"value": 60000, "currency": "USD"}, "max_count": 1}]}
    s.submit_intent(env)
    sm = s.agent.request_action(payment(48900), AIR)["signed_message"]
    bundle = dispute(s, sm).json()["bundle"]
    cp = checkpoint_from_did(s)
    assert judge(bundle, sm, cp, registry=s.cfg.payees)[0] == "authorized_by_intent"
    assert judge(bundle, sm, cp)[0] == "unauthorized"
    lying = {AIR: {"name": "Example Air", "class": "retail"}}
    assert judge(bundle, sm, cp, registry=lying)[0] == "unauthorized"
