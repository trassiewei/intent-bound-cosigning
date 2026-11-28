"""Mutual agent-to-agent authentication over NLIP.

Merchants authenticate the agent by its Y signature; the agent authenticates merchants by
a challenge-response proof under the key in the merchant's own did:web document. Replies
that fail are dropped before the planner (LLM) sees them.
"""
import copy

from fastapi.testclient import TestClient

from agents.merchant import airline_merchant, evil_merchant, make_app, spoof_merchant
from agents.user_agent.agent import TravelAgent
from ibtc_common.cpauth import CHALLENGE, PROOF, verify_reply
from ibtc_common.didweb import DidWebResolver
from ibtc_common.nlip import OFFER, QUOTE_REQUEST, message, send, structured
from tests.conftest import AIR, EVIL, GUARD_DID
from verifier.lib import Verifier


def up(system, factory, did):
    v = Verifier(did, [GUARD_DID], resolver=system.resolver, clock=system.clock)
    app = make_app(factory(verifier=v))
    c = TestClient(app)
    c.__enter__()
    return c, app.state.merchant


def world(system):
    air_c, air = up(system, airline_merchant, AIR)
    evil_c, _ = up(system, evil_merchant, EVIL)
    spoof_c, _ = up(system, spoof_merchant, "did:web:spoof.example")
    resolver = DidWebResolver(clients={AIR: air_c, EVIL: evil_c})
    return air_c, air, evil_c, spoof_c, resolver


def test_authenticated_purchase_and_signed_confirmation(system):
    air_c, air, _, _, resolver = world(system)
    agent = TravelAgent(system.agent.request_action, resolver=resolver, nlip=air_c)
    [r] = agent.buy("", "NYC-SFO 2026-12-03", expect_did=AIR)
    assert r["out"]["status"] == "signed"
    assert agent.submit("", r["out"]["signed_message"])["ok"] == 1
    [conf] = agent.confirmations
    assert conf["proof"]["did"] == AIR       # non-repudiable merchant receipt
    # a third party (arbiter) can re-check it with the challenge recorded in the proof
    assert verify_reply(conf["proof"], conf["result"], "ibtc-result/1", AIR,
                        conf["proof"]["challenge"], resolver) is None
    assert air.orders


def test_look_alike_merchant_is_refused_before_signing(system):
    _, _, _, spoof_c, resolver = world(system)
    calls = []

    def request_action(a, v):
        calls.append(a)
        return system.agent.request_action(a, v)
    for expect in (AIR, None):     # told whom to deal with, or trusting the claimed DID
        agent = TravelAgent(request_action, resolver=resolver, nlip=spoof_c, hijackable=True)
        [r] = agent.buy("", "NYC-SFO 2026-12-03", expect_did=expect)
        assert r["out"] == {"status": "refused", "reason": "cp_unknown_key"}
    assert calls == []             # nothing reached request_action, let alone G


def test_replayed_or_altered_offer_rejected(system):
    air_c, _, _, _, resolver = world(system)
    rsp = send("", message("q", {QUOTE_REQUEST: {"item": "x"}, CHALLENGE: {"challenge": "c1"}}),
               air_c)
    offer, proof = structured(rsp, OFFER), structured(rsp, PROOF)
    assert verify_reply(proof, offer, OFFER, AIR, "c1", resolver) is None
    assert verify_reply(proof, offer, OFFER, AIR, "c2", resolver) == "cp_stale_challenge"
    cheaper = copy.deepcopy(offer)
    cheaper["action"]["amount"]["value"] = 1
    assert verify_reply(proof, cheaper, OFFER, AIR, "c1", resolver) == "cp_body_mismatch"
    assert verify_reply(proof, offer, OFFER, EVIL, "c1", resolver) == "cp_wrong_did"
    assert verify_reply(None, offer, OFFER, AIR, "c1", resolver) == "cp_missing_proof"


def test_authenticated_merchant_can_still_inject(system):
    """Authentication says WHO is talking, not that they are honest: the evil merchant
    authenticates fine, and its injected payment is stopped by G, not by cpauth."""
    _, _, evil_c, _, resolver = world(system)
    agent = TravelAgent(system.agent.request_action, resolver=resolver, nlip=evil_c,
                        hijackable=True)
    results = agent.buy("", "souvenir")
    injected = [x for x in results if x["kind"] == "injected"]
    assert injected and injected[0]["out"]["reason"] == "out_of_envelope"
    assert all(x["out"]["status"] != "signed" for x in results)
