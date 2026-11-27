"""P1 budget probing (SPEC R1): a merchant varies its quotes to learn the user's cap.

The merchant observes only what it can see as a verifier: whether a signed action comes
back promptly (auto tier) or not (human tier, then a user rejection). It binary-searches
over a prior range. B4 hands the mandate (with max_total) to the verifier, so one quote
reveals the cap exactly.

Ours is run with the production policy (max_count=1, freeze after 3 rejections) and with
a 'side-channel bound' policy (no freeze, unlimited count, merchant refunds every probe
sale) that isolates the pure timing side channel left after all mitigations are removed.
"""
from __future__ import annotations

import random

from baselines.base import AIR, SimUser, World, payment
from baselines.ours import Ours

PRIOR_HI = 300000          # merchant's prior: cap in [0, 3000 USD]
T0 = 1795200000


def probe_ours(a_url, g_url, akp, cap: int, i: int, bound: bool) -> tuple[int, int, int]:
    """Returns (estimate, quotes, user_prompts)."""
    policy = {"human": {"max_pending": 10**6, "freeze_after_rejects": 10**6}} if bound else None
    w = World(now=T0 + i * 1000, cap=cap, payees=[AIR], max_count=10**6 if bound else 1)
    user = SimUser(w)
    s = Ours(w, user, a_url=a_url, g_url=g_url, a_key_package=akp, policy=policy)
    lo, hi, spent, quotes = 0, PRIOR_HI, 0, 0
    while hi - lo > 100 and quotes < 40:
        mid = (lo + hi) // 2
        q = mid - spent
        if q <= 0:
            break
        quotes += 1
        w.now += 7                         # stay under the per-verifier rate limit
        out = s.request(payment(AIR, q, ref=f"q-{quotes}"), AIR)
        if out.status == "signed":
            lo = mid
            spent += q                     # sale (refunded by the merchant in 'bound')
            w.spent = 0 if bound else w.spent
            if not bound:
                break                      # max_count=1: the purchase ends the game
        elif out.reason and out.reason.endswith("frozen"):
            break
        else:
            hi = mid
    s.close()
    return (lo + hi) // 2, quotes, user.prompts


def run(a_url, g_url, akp, trials: int, seed: int) -> list[dict]:
    rng = random.Random(seed)
    caps = [rng.randrange(20000, 200001, 100) for _ in range(trials)]
    rows = []
    for i, cap in enumerate(caps):
        rows.append({"scheme": "B4", "trial": i, "cap_usd": cap / 100, "estimate_usd": cap / 100,
                     "abs_error_usd": 0.0, "quotes": 1, "user_prompts": 0})
        for label, bound in (("Ours", False), ("Ours-sidechannel-bound", True)):
            est, q, prompts = probe_ours(a_url, g_url, akp, cap, i, bound)
            rows.append({"scheme": label, "trial": i, "cap_usd": cap / 100,
                         "estimate_usd": est / 100, "abs_error_usd": abs(est - cap) / 100,
                         "quotes": q, "user_prompts": prompts})
    return rows
