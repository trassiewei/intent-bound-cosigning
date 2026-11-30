"""Pairwise agent identities: one FROST sharing, an unlinkable identity per counterparty,
linkable only by the user (or in a dispute), and one shared lifecycle."""
import hashlib

import pytest

from arbiter.judge import judge
from eval.procs import SidecarProc, keygen
from guard.pairwise import Registry
from ibtc_common.checkpoint import shares_bind_to, verified_checkpoint
from ibtc_common.didweb import keys_from_document
from ibtc_common.merkle import verify_inclusion
from ibtc_common.messages import build_message, signing_bytes
from ibtc_common.pairwise import link_statement, verify_link
from ibtc_common.sidecar import OfflineShare
from recovery import ceremony
from tests.conftest import AIR, GUARD_DID, HOTEL, LENIENT, System, payment
from verifier.lib import Verifier

PAIRWISE = {**LENIENT, "identity": {"pairwise": True}}


def envelope(clock):
    return {"intent_id": "int-pw", "window": {"nbf": int(clock()) - 100,
                                              "exp": int(clock()) + 172800},
            "allowed": [{"type": "payment", "payees": [AIR, HOTEL],
                         "max_total": {"value": 10**7, "currency": "USD"}, "max_count": 100}]}


def make(sidecars):
    s = System(sidecars, with_intent=False, policy=PAIRWISE)
    s.submit_intent(envelope(s.clock))
    return s


@pytest.fixture
def pw(sidecars):
    return make(sidecars)


NAMES = {AIR: "Example Air", HOTEL: "Example Hotel"}


def buy(s, payee, ref):
    out = s.agent.request_action(payment(100, payee=payee, name=NAMES[payee], ref=ref), payee)
    assert out["status"] == "signed", out
    return out


def verifier(s, did_self, account, **kw):
    return Verifier(did_self, [account], resolver=s.resolver, clock=s.clock, **kw)


def doc(s, did):
    return s.resolver.resolve(did)


def cmd(s, op, **kw):
    return ceremony.user_signed(s.device, ceremony._cmd(op, s.clock, **kw))


# ---------------------------------------------------------------- unlinkability


def test_each_counterparty_sees_a_different_identity(pw):
    s = pw
    air, hotel = buy(s, AIR, "a1"), buy(s, HOTEL, "h1")
    root_kid = s.agent.kid
    ka, kh = air["signed_message"]["key_id"], hotel["signed_message"]["key_id"]
    assert len({ka, kh, root_kid}) == 3
    assert air["signer_did"] != hotel["signer_did"] != GUARD_DID
    # Same counterparty again: same pseudonym (a stable account)
    assert buy(s, AIR, "a2")["signed_message"]["key_id"] == ka

    # Each merchant verifies with ordinary Ed25519 under the key from its own pseudonym's
    # did:web document, strict mode (receipt + consistency) included.
    for res, me in ((air, AIR), (hotel, HOTEL)):
        assert verifier(s, me, res["signer_did"]).verify(res["signed_message"], me).ok
        v = verifier(s, me, res["signer_did"], require_receipt=True)
        assert v.verify(res["signed_message"], me).ok, v.forks
    # A merchant that trusts only the root DID does not recognise the pseudonym
    assert verifier(s, AIR, GUARD_DID).verify(air["signed_message"], AIR).code == "unknown_key"


def linkable_values(d):
    """Everything in a DID document that could link it to another one: raw values and the
    differences between published points (with a common offset, V_i - Y_c would be equal
    across all identities of one user)."""
    from nacl.bindings import crypto_core_ed25519_sub as sub
    y = next(iter(keys_from_document(d, d["id"]).values()))
    sh = {k: bytes.fromhex(v) for k, v in d["ibtc"]["shares"].items()}
    out = {y.hex(), d["ibtc"]["key_id"], d["ibtc"]["checkpoint"]["root"],
           d["ibtc"]["checkpoint"]["sig"], str(d["ibtc"].get("valid_until"))} - {"None"}
    out |= {v.hex() for v in sh.values()}
    out |= {sub(v, y).hex() for v in sh.values()}
    out |= {sub(sh[i], sh[j]).hex() for i in sh for j in sh if i != j}
    return out


def test_documents_and_logs_share_nothing(pw):
    s = pw
    air, hotel = buy(s, AIR, "a1"), buy(s, HOTEL, "h1")
    da, dh, dr = doc(s, air["signer_did"]), doc(s, hotel["signer_did"]), doc(s, GUARD_DID)

    assert not linkable_values(da) & linkable_values(dh)
    assert not linkable_values(da) & linkable_values(dr)
    assert "valid_until" not in da["ibtc"] and "valid_until" not in dh["ibtc"]
    # Each pseudonym's log holds only its own events (size 1 each), not the user's history
    assert da["ibtc"]["checkpoint"]["size"] == dh["ibtc"]["checkpoint"]["size"] == 1
    assert dr["ibtc"]["checkpoint"]["size"] > 5
    # ...and its checkpoint is signed by G's derived share, which binds to Y_c
    for d in (da, dh):
        assert verified_checkpoint(d, d["id"]) is not None
        y_c = next(iter(keys_from_document(d, d["id"]).values()))
        shares = {k: bytes.fromhex(v) for k, v in d["ibtc"]["shares"].items()}
        assert shares_bind_to(shares, y_c)
    # The root origin does not confirm a pseudonym's signature (that would link them)
    msg_h = hashlib.sha256(signing_bytes(air["signed_message"])).hexdigest()
    assert s.guard.get(f"/v1/receipts/{msg_h}").status_code == 404
    label = air["signer_did"].rsplit(":", 1)[1]
    assert s.guard.get(f"/p/{label}/v1/receipts/{msg_h}").status_code == 200


def test_identity_is_bound_to_its_counterparty(pw):
    """A compromised A (or a hijacked LLM) cannot use one merchant's identity with another,
    nor fall back to the root identity, which would link the user's accounts."""
    s = pw
    air = buy(s, AIR, "a1")
    ka = air["signed_message"]["key_id"]
    for kid, vid, why in ((ka, HOTEL, "pseudonym_mismatch"),
                          (s.agent.kid, AIR, "pairwise_required")):
        m = build_message(payment(100, payee=vid, name=NAMES[vid], ref="x"), vid, kid,
                          iat=int(s.clock()))
        r = s.a_post("/v1/sign-requests", json={"m": m})
        assert r.status_code == 403 and r.json()["reason"] == why


def test_root_mode_is_unchanged(system):
    out = system.agent.request_action(payment(48900), AIR)
    assert out["signed_message"]["key_id"] == system.agent.kid
    assert out["signer_did"] == GUARD_DID


# ---------------------------------------------------------------- linkability on demand


def test_user_can_prove_a_pseudonym_is_theirs(pw):
    s = pw
    air = buy(s, AIR, "a1")
    y = next(iter(keys_from_document(doc(s, GUARD_DID), GUARD_DID).values()))
    r = s.guard.post("/v1/pseudonyms/link", json=cmd(s, "link", counterparty=AIR)).json()
    stmt = r["link"]
    assert verify_link(stmt, y) and stmt["pairwise"]["did"] == air["signer_did"]
    assert stmt["pairwise"]["y"] == next(iter(
        keys_from_document(doc(s, air["signer_did"]), air["signer_did"]).values())).hex()
    # the registration is committed to by the root log (inclusion proof)
    inc = r["record"]["inclusion"]
    assert verify_inclusion(r["record"]["entry"]["h"], inc["index"], inc["size"], inc["path"],
                            inc["root"])
    # forged links fail: wrong t, wrong root, wrong DID
    bad_t = dict(stmt, t=(int.from_bytes(bytes.fromhex(stmt["t"]), "little") + 1)
                 .to_bytes(32, "little").hex())
    assert not verify_link(bad_t, y)
    assert not verify_link(stmt, bytes.fromhex(stmt["pairwise"]["y"]))
    assert not verify_link({**stmt, "pairwise": {**stmt["pairwise"], "did": HOTEL}}, y)
    # only the user's device can ask
    forged = cmd(s, "link", counterparty=AIR)
    forged["sig"] = forged["sig"][::-1]
    assert s.guard.post("/v1/pseudonyms/link", json=forged).status_code == 403


def test_link_statement_is_sound_for_any_tweak():
    from nacl.bindings import crypto_scalarmult_ed25519_base_noclamp

    from ibtc_common.pairwise import new_tweak, shift
    x = new_tweak()
    y = crypto_scalarmult_ed25519_base_noclamp(x)
    for _ in range(20):
        t = new_tweak()
        assert verify_link(link_statement(GUARD_DID, y, shift(y, t), t), y)


def test_dispute_attributes_pairwise_signature_to_root(pw):
    s = pw
    sm = buy(s, AIR, "a1")["signed_message"]
    msg_h = hashlib.sha256(signing_bytes(sm)).hexdigest()
    bundle = s.guard.post("/v1/disputes", json=cmd(s, "dispute", msg_h=msg_h)).json()["bundle"]
    root_doc = doc(s, GUARD_DID)
    y = next(iter(keys_from_document(root_doc, GUARD_DID).values()))
    verdict, why = judge(bundle, sm, root_doc["ibtc"]["checkpoint"], root=(GUARD_DID, y))
    assert verdict == "authorized_by_intent" and "pairwise" in why
    # without the root identity the arbiter cannot attribute it
    assert judge(bundle, sm, root_doc["ibtc"]["checkpoint"])[0] == "invalid_evidence"
    # a bundle whose registration record was swapped out fails
    for rec in bundle["records"]:
        if rec["entry"]["event"]["t"] == "pseudonym":
            rec["entry"]["event"]["tweak"] = "01" + "00" * 31
    assert judge(bundle, sm, root_doc["ibtc"]["checkpoint"], root=(GUARD_DID, y))[0] \
        == "invalid_evidence"


# ---------------------------------------------------------------- one lifecycle


def test_revoke_one_pseudonym_or_all(pw):
    s = pw
    air, hotel = buy(s, AIR, "a1"), buy(s, HOTEL, "h1")
    va, vh = verifier(s, AIR, air["signer_did"]), verifier(s, HOTEL, hotel["signer_did"])
    r = s.guard.post("/v1/pseudonyms/revoke", json=cmd(s, "pseudonym_revoke", counterparty=AIR))
    assert r.json()["status"] == "revoked"
    assert va.verify(air["signed_message"], AIR).code == "revoked"
    assert s.agent.request_action(payment(100, payee=AIR, name=NAMES[AIR], ref="a2"), AIR)["reason"] == "revoked"
    assert vh.verify(buy(s, HOTEL, "h2")["signed_message"], HOTEL).ok   # others unaffected
    # Revoking the root identity retires every pseudonym at once
    s.guard.post("/v1/lifecycle/revoke", json=cmd(s, "revoke", reason="test"))
    assert doc(s, hotel["signer_did"])["ibtc"]["status"] == "revoked"
    vh2 = verifier(s, HOTEL, hotel["signer_did"])
    assert vh2.verify(hotel["signed_message"], HOTEL).code == "revoked"


def test_registry_replays_identically(pw):
    s = pw
    buy(s, AIR, "a1")
    buy(s, HOTEL, "h1")
    s.guard.post("/v1/pseudonyms/revoke", json=cmd(s, "pseudonym_revoke", counterparty=HOTEL))
    live = s.guard_app.state.pseudonyms
    y = next(iter(keys_from_document(doc(s, GUARD_DID), GUARD_DID).values()))
    again = Registry(GUARD_DID, y)
    again.replay(s.guard_app.state.audit.entries)
    assert {k: (p.kid, p.revoked, p.log.checkpoint()) for k, p in again.by_label.items()} == \
        {k: (p.kid, p.revoked, p.log.checkpoint()) for k, p in live.by_label.items()}


@pytest.fixture
def fresh_pw(tmp_path):
    keys, work = tmp_path / "keys", tmp_path / "work"
    keygen(keys)
    work.mkdir()
    a = SidecarProc("agent", keys / "agent/key_package.json", keys / "agent/pubkey_package.json",
                    work)
    g = SidecarProc("guard", keys / "guard/key_package.json", keys / "guard/pubkey_package.json",
                    work)
    s = make((a, g))
    s.r = OfflineShare(keys / "offline/key_package_R.json", keys / "offline/pubkey_package.json")
    yield s
    a.stop()
    g.stop()


def test_one_refresh_rotates_every_pseudonym(fresh_pw):
    """Share refresh is done once, on the base sharing; every derived identity keeps its
    key and DID, its verifiers are untouched, and its published shares rotate."""
    s = fresh_pw
    air, hotel = buy(s, AIR, "a1"), buy(s, HOTEL, "h1")
    va, vh = verifier(s, AIR, air["signer_did"]), verifier(s, HOTEL, hotel["signer_did"])
    before = {d: doc(s, d) for d in (air["signer_did"], hotel["signer_did"], GUARD_DID)}
    assert ceremony.refresh(s.guard, s.device, s.a_sidecar, s.r, clock=s.clock)["ok"]
    # Unlinkable across the refresh too: how each document's shares moved must differ
    # (a common move a_r*i*B would link every identity of the user, and the root).
    from nacl.bindings import crypto_core_ed25519_sub as sub
    moves = {d: sub(bytes.fromhex(doc(s, d)["ibtc"]["shares"]["A"]),
                    bytes.fromhex(old["ibtc"]["shares"]["A"])) for d, old in before.items()}
    assert len(set(moves.values())) == 3
    before.pop(GUARD_DID)
    for d, old in before.items():
        new = doc(s, d)
        assert new["verificationMethod"] == old["verificationMethod"]      # same Y_c
        assert new["ibtc"]["shares"] != old["ibtc"]["shares"]              # custody rotated
        assert verified_checkpoint(new, d) is not None
    assert va.verify(buy(s, AIR, "a2")["signed_message"], AIR).ok
    assert vh.verify(buy(s, HOTEL, "h2")["signed_message"], HOTEL).ok
