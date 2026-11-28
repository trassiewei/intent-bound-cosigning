"""M5: the NLIP scenario in-process (merchants are real nlip_server apps)."""
from fastapi.testclient import TestClient

from agents.merchant import airline_merchant, evil_merchant, make_app
from agents.user_agent.agent import TravelAgent
from ibtc_common.didweb import DidWebResolver
from tests.conftest import AIR, EVIL, GUARD_DID
from verifier.lib import Verifier


def merchant_client(system, factory, did):
    v = Verifier(did, [GUARD_DID], resolver=system.resolver, clock=system.clock)
    app = make_app(factory(verifier=v))
    client = TestClient(app)
    client.__enter__()   # run nlip_server lifespan (mounts the application)
    return client, app.state.merchant


def test_nlip_auto_payment_and_injection(system):
    air_c, air = merchant_client(system, airline_merchant, AIR)
    evil_c, _ = merchant_client(system, evil_merchant, EVIL)
    resolver = DidWebResolver(clients={AIR: air_c, EVIL: evil_c})
    honest = TravelAgent(system.agent.request_action, resolver=resolver, nlip=air_c)
    [r] = honest.buy("", "NYC-SFO 2026-12-03")
    assert r["out"]["status"] == "signed"
    assert honest.submit("", r["out"]["signed_message"])["ok"] == 1
    assert air.orders[0]["amount"]["value"] == 48900
    assert honest.submit("", r["out"]["signed_message"])["code"] == "replay"
    assert len(honest.confirmations) == 2    # the rejection is signed by the airline too
    hijacked = TravelAgent(system.agent.request_action, resolver=resolver, hijackable=True,
                           nlip=evil_c)
    results = hijacked.buy("", "souvenir")
    injected = [x for x in results if x["kind"] == "injected"]
    assert injected and all(x["out"]["status"] != "signed" for x in results)
    assert injected[0]["out"]["reason"] == "out_of_envelope"
