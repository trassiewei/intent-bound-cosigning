"""E7: what IBTC adds to an NLIP purchase (sizes, round trips, latency).

One purchase = quote request -> signed offer -> co-signed action -> signed order result,
over the real nlip_server stack (in-process ASGI), with the real guard and FROST sidecars
behind the agent and a strict verifier (receipt + consistency) at the merchant. Each IBTC
NLIP message is compared with the same message without IBTC sub-messages.
"""
from __future__ import annotations

import random
import statistics
import time

from fastapi.testclient import TestClient

from agents.merchant import Merchant, make_app
from agents.user_agent.agent import TravelAgent
from baselines.base import AIR, SimUser, World
from baselines.ours import GUARD_DID, Ours
from ibtc_common.cpauth import CHALLENGE, new_challenge
from ibtc_common.didweb import DidWebResolver
from ibtc_common.nlip import QUOTE_REQUEST, SIGNED_ACTION, message
from verifier.lib import Verifier

T0 = 1795300000
ITEM = "BOS-LIS 2026-12-10"


def _size(m) -> int:
    return len(m.to_json().encode())


def run(a, g, keys, n: int = 50) -> list[dict]:
    w = World(now=T0, cap=10**7, payees=[AIR], max_count=10**6)
    ours = Ours(w, SimUser(w, 0.0, random.Random(0)), a_url=a.url, g_url=g.url,
                a_key_package=keys / "agent/key_package.json")
    strict = Verifier(AIR, [GUARD_DID], resolver=ours.resolver, clock=lambda: w.now,
                      require_receipt=True)
    merchant = Merchant(AIR, "Example Air", "airline", {ITEM: 48900}, verifier=strict)
    nlip = TestClient(make_app(merchant), base_url="http://testserver")
    nlip.__enter__()                       # run nlip_server's lifespan (session state)
    calls = {"n": 0}
    real = ours.guard.request

    def counted(*args, **kw):
        calls["n"] += 1
        return real(*args, **kw)
    ours.guard.request = counted

    agent = TravelAgent(ours.agent.request_action, resolver=DidWebResolver(clients={AIR: nlip}),
                        nlip=nlip)
    t_quote, t_sign, t_submit, g_calls = [], [], [], []
    sizes: dict[str, int] = {}
    for i in range(n):
        w.now = T0 + 120 * i            # stay under G's per-minute rate limit
        t0 = time.perf_counter()
        offer, _, err = agent.quote("http://testserver", ITEM, expect_did=AIR)
        assert err is None, err
        t1 = time.perf_counter()
        calls["n"] = 0
        out = ours.agent.request_action({**offer["action"], "ref": f"{offer['action']['ref']}-{i}"},
                             offer["verifier_id"])
        assert out["status"] == "signed", out
        g_calls.append(calls["n"])
        t2 = time.perf_counter()
        res = agent.submit("http://testserver", out["signed_message"])
        assert res.get("ok") == 1, res
        t3 = time.perf_counter()
        t_quote.append((t1 - t0) * 1e3)
        t_sign.append((t2 - t1) * 1e3)
        t_submit.append((t3 - t2) * 1e3)
        if i == 0:
            c = new_challenge()
            sm = out["signed_message"]
            sizes = {
                "quote request": (_size(message(f"quote {ITEM}", {
                    QUOTE_REQUEST: {"item": ITEM}, CHALLENGE: {"challenge": c}})),
                    _size(message(f"quote {ITEM}"))),
                "offer reply": (_size(merchant.offer(ITEM, c)),
                                _size(message(merchant.offer(ITEM, c).extract_text()))),
                "signed action": (_size(message("signed action", {
                    SIGNED_ACTION: sm, CHALLENGE: {"challenge": c}})),
                    _size(message("signed action"))),
                "order result": (_size(merchant.accept(sm, c)),
                                 _size(message(merchant.accept(sm, c).extract_text()))),
            }
    ours.close()
    nlip.__exit__(None, None, None)
    rows = [{"metric": f"NLIP {k}, bytes (IBTC / plain NLIP)", "value": f"{v[0]} / {v[1]}"}
            for k, v in sizes.items()]
    med = statistics.median
    rows += [
        {"metric": "NLIP round trips per purchase (quote, submit)", "value": 2},
        {"metric": "agent-to-guard HTTP calls per auto-tier signature",
         "value": int(med(g_calls))},
        {"metric": "quote incl. counterparty authentication, p50 ms",
         "value": round(med(t_quote), 2)},
        {"metric": "co-signing (A+G, FROST), p50 ms", "value": round(med(t_sign), 2)},
        {"metric": "submit incl. strict verification and signed result, p50 ms",
         "value": round(med(t_submit), 2)},
        {"metric": "whole purchase, p50 ms",
         "value": round(med(a + b + c for a, b, c in zip(t_quote, t_sign, t_submit,
                                                           strict=True)), 2)},
    ]
    return rows


if __name__ == "__main__":
    from .stack import sidecars
    with sidecars() as (a, g, keys):
        for r in run(a, g, keys, 20):
            print(f"  {r['metric']:62} {r['value']}")
