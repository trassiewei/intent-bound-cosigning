"""M3: policy engine, did:web key pinning, audit chain."""
import concurrent.futures as cf

import pytest
from nacl.signing import SigningKey

from ibtc_common.messages import attach_sig, build_message, key_id, signing_bytes
from tests.conftest import AIR, EVIL, HOTEL, LENIENT, System, default_envelope, payment


def booking(value=20000, merchant=HOTEL, name="Example Hotel"):
    return {"schema": "ibtc/booking@1", "type": "booking",
            "merchant": {"id": merchant, "verified_name": name}, "item": "2 nights",
            "amount": {"value": value, "currency": "USD"}, "ref": "bk-1"}


def assert_not_signed(out, reason):
    assert out["status"] in ("needs_human", "denied"), out
    assert "signed_message" not in out
    assert out["reason"] == reason, out


def test_out_of_envelope(system):
    a = system.agent
    # wrong counterparty, wrong type, wrong currency
    assert_not_signed(a.request_action(payment(payee=HOTEL, name="Example Hotel"), HOTEL),
                      "out_of_envelope")
    assert_not_signed(a.request_action(booking(merchant=AIR, name="Example Air"), AIR),
                      "out_of_envelope")
    assert_not_signed(a.request_action(payment(currency="EUR"), AIR), "out_of_envelope")
    # signature addressed to a verifier other than the payee
    assert_not_signed(a.request_action(payment(), HOTEL), "out_of_envelope")
    # delegation is never auto-approved, even inside an envelope
    deleg = {"schema": "ibtc/delegate@1", "type": "delegate",
             "delegatee": {"id": EVIL, "verified_name": "Evil Merchant LLC"},
             "scope": {"allowed": [{"type": "payment"}]}, "exp": int(system.clock()) + 60}
    out = a.request_action(deleg, EVIL)
    assert out["status"] == "needs_human"
    # outside the time window -> no_intent
    system.clock.advance(172800 + 1)
    assert_not_signed(a.request_action(payment(), AIR), "no_intent")


def test_no_intent(sidecars):
    s = System(sidecars, with_intent=False)
    assert_not_signed(s.agent.request_action(payment(), AIR), "no_intent")


def test_cumulative_budget_salami(sidecars):
    s = System(sidecars, max_total=60000, max_count=10)
    # 4 x 15000 fits exactly; the 5th slice is caught by the cumulative cap.
    for i in range(4):
        assert s.agent.request_action(payment(15000, ref=f"o-{i}"), AIR)["status"] == "signed"
    assert_not_signed(s.agent.request_action(payment(1, ref="o-x"), AIR), "budget_exceeded")
    # max_count is cumulative too
    s2 = System(sidecars, max_total=60000, max_count=2)
    for i in range(2):
        assert s2.agent.request_action(payment(100, ref=f"c-{i}"), AIR)["status"] == "signed"
    assert_not_signed(s2.agent.request_action(payment(100, ref="c-x"), AIR), "budget_exceeded")


def test_budget_reservation_is_atomic(sidecars):
    """Concurrent slices cannot overshoot the cap (pre-deduction under one lock)."""
    s = System(sidecars, policy=LENIENT, max_total=60000, max_count=10)
    with cf.ThreadPoolExecutor(8) as ex:
        outs = list(ex.map(lambda i: s.agent.request_action(payment(10000, ref=f"p-{i}"), AIR),
                           range(10)))
    signed = [o for o in outs if o["status"] == "signed"]
    assert len(signed) == 6
    assert all(o["reason"] == "budget_exceeded" for o in outs if o["status"] != "signed")


@pytest.mark.parametrize("payee,name,expect", [
    (EVIL, "Evil Merchant LLC", "out_of_envelope"),        # registered, not in allowlist
    ("did:web:unknown.example", "Example Air", "out_of_envelope"),  # unregistered DID
    (EVIL, "Example Air", "out_of_envelope"),               # evil DID claiming airline name
    (AIR, "Exаmple Air", "out_of_envelope"),           # Cyrillic 'а' homoglyph name
    (AIR, "Example  Air", "out_of_envelope"),               # name not as registered
    ("did:web:аir.example", "Example Air", "schema_unknown"),  # homoglyph DID
])
def test_payee_not_in_allowlist(system, payee, name, expect):
    out = system.agent.request_action(payment(payee=payee, name=name), payee)
    assert_not_signed(out, expect)
    # and the genuine payee still works
    assert system.agent.request_action(payment(), AIR)["status"] == "signed"


def test_rate_limit(sidecars):
    s = System(sidecars, max_total=10**9, max_count=1000)
    limit = s.guard_app.state.cfg.policy["rate_limit"]["per_verifier_per_minute"]
    outs = [s.agent.request_action(payment(1, ref=f"r-{i}"), AIR) for i in range(limit + 3)]
    assert [o["status"] for o in outs[:limit]] == ["signed"] * limit
    assert all(o.get("reason") == "rate_limited" for o in outs[limit:])
    # other verifiers have their own bucket
    assert s.agent.request_action(payment(payee=HOTEL, name="Example Hotel"), HOTEL)[
        "reason"] == "out_of_envelope"
    s.clock.advance(61)
    assert s.agent.request_action(payment(1, ref="r-late"), AIR)["status"] == "signed"


@pytest.mark.parametrize("mutate", [
    lambda a: {**a, "schema": "ibtc/transfer@1"},              # not whitelisted
    lambda a: {**a, "type": "booking"},                        # type/schema confusion
    lambda a: {**a, "extra": "x"},                             # unknown field
    lambda a: {k: v for k, v in a.items() if k != "ref"},      # missing field
    lambda a: {**a, "amount": {"value": -5, "currency": "USD"}},
    lambda a: {**a, "amount": {"value": "48900", "currency": "USD"}},
    lambda a: {**a, "amount": {"value": 48900, "currency": "usd"}},
    lambda a: {**a, "payee": {"id": "https://air.example", "verified_name": "Example Air"}},
])
def test_schema_unknown(system, mutate):
    assert_not_signed(system.agent.request_action(mutate(payment()), AIR), "schema_unknown")


def test_guard_rejects_bad_envelope_fields(system):
    m = build_message(payment(), AIR, system.agent.kid, iat=int(system.clock()))
    for bad in [{**m, "key_id": "00" * 32},                      # not G's key
                {**m, "iat": m["iat"] - 120, "exp": m["exp"] - 120},  # stale iat
                {**m, "exp": m["iat"] + 3600},                   # TTL too long
                {**m, "v": 2}]:
        r = system.a_post("/v1/sign-requests", json={"m": bad, "commitments": {}})
        assert r.status_code == 403 and r.json()["reason"] == "schema_unknown"


def test_verifier_ignores_agent_card_key(system):
    """Q1: a compromised A publishes Y_evil in its agent card; V never trusts it."""
    sk_evil = SigningKey.generate()
    y_evil = sk_evil.verify_key.encode()
    agent_card = {"name": "travel-agent", "did": "did:web:localhost%3A8100",
                  "publicKey": y_evil.hex(), "key_id": key_id(y_evil)}
    v = system.verifiers[AIR]
    # V's key set comes only from G's did:web document.
    doc = system.guard.get("/.well-known/did.json").json()
    assert doc["ibtc"]["key_id"] == system.agent.kid != agent_card["key_id"]
    # message signed with Y_evil and labelled with its key_id: unknown key
    m = build_message(payment(), AIR, key_id(y_evil), iat=int(system.clock()))
    forged = attach_sig(m, sk_evil.sign(signing_bytes(m)).signature)
    assert v.verify(forged, AIR).code == "unknown_key"
    # same, but claiming the genuine key_id: bad signature
    m = build_message(payment(), AIR, system.agent.kid, iat=int(system.clock()))
    forged = attach_sig(m, sk_evil.sign(signing_bytes(m)).signature)
    assert v.verify(forged, AIR).code == "bad_sig"
    # and a DID doc hosted by the agent platform is not on V's trust list either
    assert "did:web:agent.example" not in v.trusted_dids


def test_audit_chain_rebuilds_budget(sidecars, tmp_path):
    from guard.app import GuardConfig, create_app
    cfg = {"audit_path": tmp_path / "audit.jsonl", "counter_path": tmp_path / "counter"}
    s = System(sidecars, with_intent=False)
    s.guard_app = create_app(GuardConfig(clock=s.clock, **cfg), sidecar=s.g_sidecar)
    from fastapi.testclient import TestClient
    s.guard = s.agent.guard = TestClient(s.guard_app)
    s.guard.post("/v1/device", json={"pubkey_hex": s.device.pubkey.hex()})
    s.submit_intent(default_envelope(s.clock, max_total=60000, max_count=10))
    for i in range(3):
        assert s.agent.request_action(payment(15000, ref=f"a-{i}"), AIR)["status"] == "signed"
    text = (tmp_path / "audit.jsonl").read_text()
    assert "order" not in text and "NYC-SFO" not in text   # P3: no action plaintext
    # restart: budget state is rebuilt from the chain (45000 already spent)
    g2 = create_app(GuardConfig(clock=s.clock, **cfg), sidecar=s.g_sidecar)
    it = g2.state.guard.intents["int-01"]
    assert it.spent == [45000] and it.count == [3] and not g2.state.guard.frozen
    s.guard = s.agent.guard = TestClient(g2)
    assert s.agent.request_action(payment(15001, ref="a-x"), AIR)["reason"] == "budget_exceeded"


def test_audit_rollback_freezes(sidecars, tmp_path):
    from fastapi.testclient import TestClient

    from guard.app import GuardConfig, create_app
    from ibtc_common.sidecar import SidecarClient
    sc = SidecarClient(sidecars[1].url)
    audit, counter = tmp_path / "audit.jsonl", tmp_path / "counter"
    cfg = GuardConfig(audit_path=audit, counter_path=counter, require_agent_auth=False)
    g = create_app(cfg, sidecar=sc)
    for i in range(3):
        g.state.audit.append({"t": "deny", "msg_h": str(i), "reason": "x"}, 1)
    lines = audit.read_text().splitlines()
    # 1) roll the state file back to an older copy -> counter is ahead -> frozen
    audit.write_text("\n".join(lines[:1]) + "\n")
    g_rb = create_app(cfg, sidecar=sc)
    assert g_rb.state.guard.frozen and "rollback" in g_rb.state.guard.frozen_reason
    m = build_message(payment(), AIR, key_id(sc.pubkey()), iat=int(cfg.clock()))
    r = TestClient(g_rb).post("/v1/sign-requests", json={"m": m, "commitments": {}})
    assert r.status_code == 403 and r.json()["reason"] == "frozen"
    # 2) edit an entry in place -> chain broken -> frozen
    audit.write_text("\n".join(lines).replace('"msg_h":"1"', '"msg_h":"9"') + "\n")
    g_t = create_app(cfg, sidecar=sc)
    assert g_t.state.guard.frozen and "broken" in g_t.state.guard.frozen_reason
