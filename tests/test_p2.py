"""M2: P2 end-to-end (auto tier) and V-side checks."""
import pytest
from fastapi.testclient import TestClient

from agent_signer.app import create_app as create_agent_app
from ibtc_common.jcs import CanonError, jcs, parse
from ibtc_common.messages import build_message, signing_bytes
from tests.conftest import AIR, HOTEL, payment


def test_auto_sign_ok(system):
    out = system.agent.request_action(payment(), AIR)
    assert out["status"] == "signed", out
    sm = out["signed_message"]
    assert "tier" not in sm          # tier only when V asks for it (R1)
    assert system.verifiers[AIR].verify(sm, AIR).ok
    # Same flow through A's HTTP interface (the LLM's only tool).
    system.guard.post("/v1/intents", json=system.device.sign_envelope({
        "intent_id": "int-02",
        "allowed": [{"type": "payment", "payees": [AIR],
                     "max_total": {"value": 1000, "currency": "USD"}, "max_count": 1}],
        "window": {"nbf": int(system.clock()) - 1, "exp": int(system.clock()) + 100}}))
    api = TestClient(create_agent_app(signer=system.agent))
    r = api.post("/v1/request_action", json={"action": payment(500, ref="o-2"), "verifier_id": AIR})
    assert r.status_code == 200 and r.json()["status"] == "signed"
    assert system.verifiers[AIR].verify(r.json()["signed_message"], AIR).ok


def test_guard_message_mismatch(system):
    """Compromised A gets G to approve m, then asks G to sign a different message."""
    m = build_message(payment(10000), AIR, system.agent.kid, iat=int(system.clock()))
    _sid_a, comm_a = system.a_sidecar.round1()
    r = system.guard.post("/v1/sign-requests", json={"m": m, "commitments": comm_a})
    assert r.status_code == 200
    rid, comm_g = r.json()["request_id"], r.json()["commitments"]
    evil = build_message(payment(10000, payee="did:web:evil.example", name="Example Air"),
                         "did:web:evil.example", system.agent.kid, iat=int(system.clock()))
    pkg = system.a_sidecar.signing_package({"A": comm_a, "G": comm_g}, signing_bytes(evil))
    r = system.guard.post(f"/v1/sign-requests/{rid}/round2", json={"signing_package": pkg})
    assert r.status_code == 403 and r.json()["reason"] == "message_mismatch"
    # The G session is burnt: retrying with the honest package fails too.
    pkg_ok = system.a_sidecar.signing_package({"A": comm_a, "G": comm_g}, signing_bytes(m))
    r = system.guard.post(f"/v1/sign-requests/{rid}/round2", json={"signing_package": pkg_ok})
    assert r.status_code == 403
    # Budget reservation was rolled back: a fresh honest request still fits.
    assert system.agent.request_action(payment(48900), AIR)["status"] == "signed"


def test_replay_rejected(system):
    sm = system.agent.request_action(payment(), AIR)["signed_message"]
    v = system.verifiers[AIR]
    assert v.verify(sm, AIR).ok
    assert v.verify(sm, AIR).code == "replay"
    assert v.verify(dict(sm), AIR).code == "replay"


def test_wrong_verifier_rejected(system):
    sm = system.agent.request_action(payment(), AIR)["signed_message"]
    assert system.verifiers[HOTEL].verify(sm, HOTEL).code == "wrong_verifier"
    tampered = {**sm, "verifier_id": HOTEL}
    assert system.verifiers[HOTEL].verify(tampered, HOTEL).code == "bad_sig"
    assert system.verifiers[AIR].verify(sm, AIR).ok   # still usable at the right V


def test_expired_rejected(system):
    sm = system.agent.request_action(payment(), AIR)["signed_message"]
    assert sm["exp"] - sm["iat"] == 300
    system.clock.advance(300 + 31)
    assert system.verifiers[AIR].verify(sm, AIR).code == "expired"


def test_expired_not_yet_valid(system):
    sm = system.agent.request_action(payment(), AIR)["signed_message"]
    system.clock.advance(-60)
    assert system.verifiers[AIR].verify(sm, AIR).code == "expired"


def test_tier_required(system):
    sm = system.agent.request_action(payment(), AIR)["signed_message"]
    assert system.verifiers[AIR].verify(sm, AIR, require_tier="human").code == "tier_required"


def test_jcs_rejects_float_and_dup_keys(system):
    for bad in [b'{"a":1.5}', b'{"a":1e3}', b'{"a":1,"a":2}', b'{"a":true}', b'{"a":null}',
                b'{"a":NaN}', b'\xff{"a":1}', '{"a":"é"}'.encode(), '{"é":1}'.encode(),
                b'{"a":9007199254740993}']:
        with pytest.raises(CanonError):
            parse(bad)
    assert jcs(parse(b'{"b":"\xc3\xa9","a":[1,{"d":2,"c":3}]}')) == \
        '{"a":[1,{"c":3,"d":2}],"b":"é"}'.encode()
    # G refuses a float amount (sent as raw JSON so the float survives transport).
    m = build_message(payment(), AIR, system.agent.kid, iat=int(system.clock()))
    raw = jcs(m).decode().replace('"value":48900', '"value":489.0')
    r = system.guard.post("/v1/sign-requests", content='{"m":' + raw + ',"commitments":{}}',
                          headers={"content-type": "application/json"})
    assert r.status_code == 403 and r.json()["reason"] == "schema_unknown"
    # G refuses duplicate keys even though a lenient parser would accept "last wins".
    raw = jcs(m).decode().replace('"value":48900', '"value":48900,"value":4890000')
    r = system.guard.post("/v1/sign-requests", content='{"m":' + raw + ',"commitments":{}}',
                          headers={"content-type": "application/json"})
    assert r.status_code == 403 and r.json()["reason"] == "schema_unknown"
    # V rejects a float in an otherwise well-formed signed message.
    sm = system.agent.request_action(payment(), AIR)["signed_message"]
    bad = {**sm, "action": {**sm["action"], "amount": {"value": 489.0, "currency": "USD"}}}
    assert system.verifiers[AIR].verify(bad, AIR).code == "schema_invalid"


def test_denied_requests_leave_no_live_nonces(system):
    """Regression: A must not run round 1 before G approves (session exhaustion)."""
    for i in range(30):
        assert system.agent.request_action(payment(payee=HOTEL, name="Example Hotel",
                                                   ref=f"d-{i}"), HOTEL)["status"] != "signed"
    assert system.agent.request_action(payment(), AIR)["status"] == "signed"
