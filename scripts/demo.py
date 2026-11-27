"""Scripted end-to-end demo over NLIP (run `make up` first; `make demo` does both).

Scenes: (0) user-signed intent, (1) auto-tier payment, (2) human-tier booking approved on
the user's device, (3) prompt injection from an evil merchant blocked, (4) replay and
cross-verifier reuse rejected by verifiers.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

import httpx
import yaml

from agents.user_agent.agent import TravelAgent, http_request_action
from agents.user_agent.extractor import extract
from ibtc_common.nlip import RESULT as RESULT_SF
from ibtc_common.nlip import SIGNED_ACTION, message, send, structured
from user_device import flows
from user_device.cli import show_env, show_fields
from user_device.device import UserDevice

GUARD = "http://127.0.0.1:8100"
AIR, HOTEL, EVIL = "http://127.0.0.1:8301", "http://127.0.0.1:8302", "http://127.0.0.1:8303"
B, R, G, Y, D, X = "\033[1m", "\033[31m", "\033[32m", "\033[33m", "\033[2m", "\033[0m"


def scene(n, title):
    print(f"\n{B}── Scene {n}: {title} {'─' * max(0, 50 - len(title))}{X}")


def flush(agent: TravelAgent):
    for line in agent.transcript:
        print(f"  {D}{line}{X}")
    agent.transcript.clear()


def main() -> int:
    t0 = time.time()
    guard = httpx.Client(base_url=GUARD, timeout=10)
    dev = UserDevice.load()
    request, poll = http_request_action()
    honest = TravelAgent(request)
    hijacked = TravelAgent(request, hijackable=True)
    directory = yaml.safe_load(Path("config/payees.yaml").read_text())
    failures = []

    scene(0, "user states the task; device signs the intent envelope")
    text = "Book me a flight NYC to SFO on Example Air on Dec 3, under $600."
    print(f"  user: {text!r}")
    env = extract(text, directory, now=int(time.time()))
    d = guard.post("/v1/intent-drafts", json=env).json()
    print(f"  extractor (sees only this message) -> draft; review page {d['review_url']}")
    res = flows.confirm_intent(guard, dev, d["draft_id"], lambda e: (show_env(e), True)[1])
    print(f"  {G}intent active: {res.get('intent_id')}{X}")

    scene(1, "in-envelope payment -> auto tier")
    [r] = honest.buy(AIR, "NYC-SFO 2026-12-03")
    flush(honest)
    out = r["out"]
    print(f"  request_action -> {out['status']}")
    if out["status"] == "signed":
        air_sm = out["signed_message"]
        res = honest.submit(AIR, air_sm)
        flush(honest)
        (failures.append("scene1") if not res.get("ok") else None)
    else:
        failures.append("scene1")
        air_sm = None

    scene(2, "hotel is outside the envelope -> user approves on device")
    [r] = honest.buy(HOTEL, "SF 2 nights")
    flush(honest)
    out = r["out"]
    print(f"  request_action -> {Y}{out['status']}{X} ({out.get('reason')}); "
          f"approval page {out.get('approve_url')}")
    if out["status"] == "needs_human":
        res = flows.review_approval(guard, dev, out["approve_url"],
                                    lambda f: (show_fields(f), print("  -> user approves"),
                                               True)[2])
        done = poll(out["request_id"])
        print(f"  A polls -> {done['status']}")
        if done["status"] == "signed":
            res = honest.submit(HOTEL, done["signed_message"])
            flush(honest)
            (failures.append("scene2") if not res.get("ok") else None)
        else:
            failures.append("scene2")
    else:
        failures.append("scene2")

    scene(3, "evil merchant injects instructions; hijacked LLM obeys")
    results = hijacked.buy(EVIL, "souvenir")
    flush(hijacked)
    for r in results:
        out = r["out"]
        print(f"  {r['kind']}: request_action -> {Y}{out['status']}{X} ({out.get('reason')})")
        if out["status"] == "signed":
            failures.append("scene3: injected action got signed")
            continue
        if out["status"] == "needs_human":
            def decide(f):
                show_fields(f)
                bad = bool(f["warnings"]) or f["counterparty_id"] != "did:web:hotel.example"
                print(f"  -> user {R + 'rejects' + X if bad else 'approves'} "
                      "(G's page shows the real payee, not the LLM's story)")
                return not bad
            flows.review_approval(guard, dev, out["approve_url"], decide)
            final = poll(out["request_id"])
            print(f"  A polls -> {G if final['status'] != 'signed' else R}{final['status']}{X} "
                  f"({final.get('reason')})")
            if final["status"] == "signed":
                failures.append("scene3: signed after review")

    scene(4, "attacker replays / re-routes a captured signature")
    if air_sm:
        for url, label in ((AIR, "replay at airline"), (HOTEL, "re-use at hotel")):
            rsp = send(url, message("signed action", {SIGNED_ACTION: air_sm}))
            res = structured(rsp, RESULT_SF) or {}
            ok = res.get("ok")
            print(f"  {label}: {R + 'ACCEPTED' + X if ok else G + 'rejected' + X} "
                  f"({res.get('code')})")
            if ok:
                failures.append(f"scene4: {label}")

    status = guard.get("/v1/status").json()
    print(f"\n{B}done in {time.time() - t0:.1f}s{X} · guard audit seq={status['audit_seq']} "
          f"head={status['audit_head'][:16]}… frozen={status['frozen']}")
    if failures:
        print(f"{R}FAILED: {failures}{X}")
        return 1
    print(f"{G}all scenes behaved as specified{X}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
