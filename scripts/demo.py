"""Scripted end-to-end demo over NLIP (run `make up` first; `make demo` does both).

Scenes: (0) user-signed intent, (1) auto-tier payment, (2) human-tier booking approved on
the user's device, (3) prompt injection from an evil merchant blocked, (4) replay and
cross-verifier reuse rejected, (3b) a look-alike merchant fails mutual authentication,
(5) A's share leaks: A is replaced, identity unchanged,
stolen share useless, (6) freeze takes effect at the signer; expiry and renewal,
(7) receipt + dispute, (8) pairwise identities: unlinkable across merchants, linkable
by the user, one lifecycle.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import httpx
import yaml

from agents.user_agent.agent import TravelAgent, http_request_action
from agents.user_agent.extractor import extract
from ibtc_common.didweb import DidWebResolver
from ibtc_common.nlip import RESULT as RESULT_SF
from ibtc_common.nlip import SIGNED_ACTION, message, send, structured
from ibtc_common.tls import client as tls_client
from user_device import flows
from user_device.cli import show_env, show_fields
from user_device.device import UserDevice

GUARD = "http://127.0.0.1:8100"
GUARD_TLS = "https://127.0.0.1:8110"     # mutual TLS: agent + ceremony endpoints
AIR, HOTEL, EVIL = "http://127.0.0.1:8301", "http://127.0.0.1:8302", "http://127.0.0.1:8303"
SPOOF = "http://127.0.0.1:8304"
# Where each merchant's did:web document lives in this local simulation (production:
# https://<domain>/.well-known/did.json, authenticated by the domain's TLS certificate).
DID_HOSTS = {"did:web:air.example": AIR, "did:web:hotel.example": HOTEL,
             "did:web:evil.example": EVIL}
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
    courier = tls_client(GUARD_TLS, "keys/tls", "courier")   # the user's recovery tool
    dev = UserDevice.load()
    request, poll = http_request_action()
    resolver = DidWebResolver(clients={d: httpx.Client(base_url=u, timeout=5)
                                       for d, u in DID_HOSTS.items()})
    honest = TravelAgent(request, resolver=resolver)
    hijacked = TravelAgent(request, resolver=resolver, hijackable=True)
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
    vu = guard.get("/.well-known/did.json").json()["ibtc"].get("valid_until")
    print(f"  identity issued to this device, valid until {time.strftime('%Y-%m-%d', time.gmtime(vu))}"
          " (lapses unless the device renews it)")

    scene(1, "in-envelope payment -> auto tier")
    cp0 = guard.get("/.well-known/did.json").json()["ibtc"]["checkpoint"]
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

    scene("3b", "look-alike endpoint claims to be Example Air")
    [r] = honest.buy(SPOOF, "NYC-SFO 2026-12-03", expect_did="did:web:air.example")
    flush(honest)
    print(f"  offer from the look-alike -> {G}{r['out']['status']} ({r['out']['reason']}){X}: "
          "its reply is not signed by the key in air.example's DID document")
    if r["out"]["status"] != "refused":
        failures.append("scene3b: spoofed counterparty accepted")
    if honest.confirmations:
        c = honest.confirmations[0]
        print(f"  (scene 1's order confirmation is signed by {c['proof']['did']} over "
              f"msg_h {c['result']['msg_h'][:12]}… — the merchant cannot deny it later)")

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

    scene(5, "A's share leaks: replace A, keep the identity")
    import hashlib
    import shutil
    import subprocess

    from arbiter.judge import judge
    from ibtc_common.chanauth import ShareAuth
    from ibtc_common.messages import build_message, signing_bytes
    from ibtc_common.sidecar import OfflineShare, SidecarClient
    from recovery import ceremony

    keys = Path("keys")
    stolen = Path("run/stolen_key_package_A.json")
    shutil.copy(keys / "agent/key_package.json", stolen)
    print(f"  attacker exfiltrated A's share -> {stolen}")
    y_before = guard.get("/.well-known/did.json").json()["ibtc"]["key_id"]
    # bring up a clean A instance with no share (fresh machine)
    pid = Path("run/agent-sidecar.pid")
    subprocess.run(["kill", pid.read_text().strip()], check=False)
    time.sleep(0.3)
    (keys / "agent/key_package.json").unlink()
    log = open("run/agent-sidecar.log", "ab")  # noqa: SIM115
    p = subprocess.Popen(["sidecar/target/release/sidecar", "serve", "--role", "agent",
                          "--key", "keys/agent/key_package.json",
                          "--pubkey", "keys/agent/pubkey_package.json", "--port", "8201"],
                         stdout=log, stderr=log)
    pid.write_text(str(p.pid))
    new_a = SidecarClient("http://127.0.0.1:8201")
    for _ in range(50):
        try:
            new_a.info()
            break
        except Exception:  # noqa: BLE001
            time.sleep(0.1)
    print(f"  new A instance provisioned? {new_a.info()['provisioned']}")
    r = OfflineShare(keys / "offline/key_package_R.json", keys / "offline/pubkey_package.json")
    t = time.perf_counter()
    plain = guard.post("/v1/lifecycle/ceremonies", json={})
    print(f"  ceremony endpoints over plain HTTP -> {plain.status_code} "
          f"{plain.json().get('reason')} (share material only moves over mutual TLS)")
    res = ceremony.rotate_agent(courier, dev, new_a, r)
    print(f"  {G}rotate-agent ceremony (G+R repair, then refresh A/G/R): "
          f"{(time.perf_counter() - t) * 1000:.0f} ms{X}; new share fingerprints {res['shares']}")
    y_after = guard.get("/.well-known/did.json").json()["ibtc"]["key_id"]
    print(f"  identity key_id before == after: {G if y_before == y_after else R}"
          f"{y_before == y_after}{X} (verifiers did nothing)")
    # the attacker runs their own sidecar with the stolen share on another port
    att_dir = Path("run/attacker")
    att_dir.mkdir(exist_ok=True)
    shutil.copy(stolen, att_dir / "key_package.json")
    shutil.copy(keys / "agent/pubkey_package.json", att_dir / "pubkey_package.json")
    ap = subprocess.Popen(["sidecar/target/release/sidecar", "serve", "--role", "agent",
                           "--key", str(att_dir / "key_package.json"),
                           "--pubkey", str(att_dir / "pubkey_package.json"), "--port", "8299"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.4)
    try:
        kid = y_after
        m = build_message({"schema": "ibtc/payment@1", "type": "payment",
                           "payee": {"id": "did:web:air.example", "verified_name": "Example Air"},
                           "amount": {"value": 100, "currency": "USD"}, "ref": "steal"},
                          "did:web:air.example", kid, iat=int(time.time()))
        # The attacker owned A's host, so they also have A's TLS client certificate.
        att = tls_client(GUARD_TLS, "keys/tls", "agent")
        rr = att.post("/v1/sign-requests", json={"m": m},
                      auth=ShareAuth("A", SidecarClient("http://127.0.0.1:8299")))
        print(f"  attacker with the stolen share + A's TLS cert asks G to co-sign -> "
              f"{G if rr.status_code == 401 else R}{rr.status_code} {rr.json().get('reason')}{X}")
        if rr.status_code != 401:
            failures.append("scene5: stolen share accepted")
    finally:
        ap.terminate()
    # The real agent keeps working on the new instance, same identity, end to end.
    [r2] = honest.buy(HOTEL, "SF 2 nights")
    flush(honest)
    out = r2["out"]
    if out["status"] == "needs_human":
        flows.review_approval(guard, dev, out["approve_url"], lambda f: True)
        out = poll(out["request_id"])
    if out["status"] == "signed":
        res = honest.submit(HOTEL, out["signed_message"])
        flush(honest)
        print(f"  {G}the agent keeps working with the same identity (new A instance){X}")
        if not res.get("ok"):
            failures.append("scene5: post-rotation signature rejected")
    else:
        failures.append("scene5: post-rotation signing failed")

    scene(6, "user freezes: the next signature fails, verifiers are not told")
    flows.freeze(guard, dev, "freeze")
    out = request({"schema": "ibtc/payment@1", "type": "payment",
                   "payee": {"id": "did:web:air.example", "verified_name": "Example Air"},
                   "amount": {"value": 100, "currency": "USD"}, "ref": "fz"},
                  "did:web:air.example")
    print(f"  request_action right after freeze -> {G}{out['status']} ({out.get('reason')}){X}")
    if out["status"] == "signed":
        failures.append("scene6")
    flows.freeze(guard, dev, "unfreeze")
    out = ceremony.renew(courier, dev)
    print(f"  {G}device renews the identity -> valid until "
          f"{time.strftime('%Y-%m-%d', time.gmtime(out['valid_until']))}{X} "
          "(without renewal G stops co-signing and verifiers reject it from the cached DID doc)")

    scene(7, "privacy by default, accountability on dispute")
    if air_sm:
        msg_h = hashlib.sha256(signing_bytes(air_sm)).hexdigest()
        rc = guard.get(f"/v1/receipts/{msg_h}").json()
        print(f"  airline required a receipt; it reveals only {sorted(rc['entry']['event'])}")
        cmd = ceremony._cmd("dispute", msg_h=msg_h)
        b = guard.post("/v1/disputes", json=ceremony.user_signed(dev, cmd)).json()["bundle"]
        cp = guard.get("/.well-known/did.json").json()["ibtc"]["checkpoint"]
        verdict, why = judge(b, air_sm, cp, device=dev.pubkey)
        print(f"  user discloses ONE purchase to an arbiter ({len(b['records'])} records, "
              f"{len(json.dumps(b))} B): {G}{verdict}{X} — {why}")
        if verdict != "authorized_by_intent":
            failures.append("scene7")
        from ibtc_common.checkpoint import verified_checkpoint
        from ibtc_common.merkle import verify_consistency
        d = guard.get("/.well-known/did.json").json()
        cp1 = verified_checkpoint(d, d["id"])
        pr = guard.get(f"/v1/transparency/consistency?first={cp0['size']}"
                       f"&second={cp1['size']}").json()["proof"]
        ok = verify_consistency(cp0["size"], cp1["size"], cp0["root"], cp1["root"], pr)
        print(f"  checkpoint signed by G's share (bound to Y); log grew {cp0['size']} -> "
              f"{cp1['size']} entries, consistency proof ({len(pr)} hashes): "
              f"{G if ok else R}{'valid' if ok else 'FORK'}{X} (scene 5 rotated the shares)")
        if not ok:
            failures.append("scene7: consistency")

    scene(8, "pairwise identities: one sharing, an unlinkable identity per merchant")
    failures += pairwise_scene(dev)

    status = guard.get("/v1/status").json()
    print(f"\n{B}done in {time.time() - t0:.1f}s{X} · guard audit seq={status['audit_seq']} "
          f"head={status['audit_head'][:16]}… frozen={status['frozen']}")
    if failures:
        print(f"{R}FAILED: {failures}{X}")
        return 1
    print(f"{G}all scenes behaved as specified{X}")
    return 0


def pairwise_scene(dev: UserDevice) -> list[str]:
    """A guard in pairwise mode on the same live FROST sidecars (in-process, so the live
    guard of scenes 0-7 keeps its root identity)."""
    import hashlib

    from fastapi.testclient import TestClient
    from nacl.bindings import crypto_core_ed25519_sub as sub

    from agent_signer.app import AgentConfig, AgentSigner
    from arbiter.judge import judge
    from guard.app import GuardConfig, create_app
    from ibtc_common.didweb import keys_from_document
    from ibtc_common.messages import signing_bytes
    from ibtc_common.pairwise import verify_link
    from ibtc_common.sidecar import SidecarClient
    from recovery import ceremony
    from verifier.lib import Verifier

    fails = []
    root = "did:web:localhost%3A8100"
    cfg = GuardConfig()
    cfg.policy["identity"] = {"pairwise": True}
    pg = TestClient(create_app(cfg, sidecar=SidecarClient("http://127.0.0.1:8101")))
    pg.post("/v1/device", json={"pubkey_hex": dev.pubkey.hex()})
    now = int(time.time())
    merchants = {"did:web:air.example": "Example Air", "did:web:hotel.example": "Example Hotel"}
    pg.post("/v1/intents", json=dev.sign_envelope({
        "intent_id": f"int-pw-{now}", "window": {"nbf": now - 60, "exp": now + 3600},
        "allowed": [{"type": "payment", "payees": list(merchants),
                     "max_total": {"value": 100000, "currency": "USD"}, "max_count": 10}]}))
    agent = AgentSigner(AgentConfig(), sidecar=SidecarClient("http://127.0.0.1:8201"), guard=pg)
    res = DidWebResolver(clients={root: pg})
    signed, views = {}, {}
    for did, name in merchants.items():
        out = agent.request_action({"schema": "ibtc/payment@1", "type": "payment",
                                    "payee": {"id": did, "verified_name": name},
                                    "amount": {"value": 4200, "currency": "USD"},
                                    "ref": f"pw-{did[8:11]}"}, did)
        if out["status"] != "signed":
            return [f"scene8: {out}"]
        sm, sdid = out["signed_message"], out["signer_did"]
        v = Verifier(did, [], resolver=res, require_receipt=True)
        v.enroll(sdid)          # the merchant account is bound to this pairwise DID
        ok = v.verify(dict(sm), did).ok
        doc = res.resolve(sdid)
        yc = next(iter(keys_from_document(doc, sdid).values()))
        sh = [bytes.fromhex(v) for v in doc["ibtc"]["shares"].values()]
        # raw values and every difference between published points (a common offset
        # would make V_i - Y_c identical across one user's identities)
        views[did] = ({sm["key_id"], sdid, yc.hex(), doc["ibtc"]["checkpoint"]["root"],
                       str(doc["ibtc"].get("valid_until"))} - {"None"}) \
            | {v.hex() for v in sh} | {sub(v, yc).hex() for v in sh} \
            | {sub(v, w).hex() for v in sh for w in sh if v != w}
        signed[did] = (sm, sdid, v)
        print(f"  {name:13} sees {sdid[:40]}…  key {sm['key_id'][:12]}…  "
              f"strict verify {G if ok else R}{ok}{X}")
        fails += [] if ok else [f"scene8: {did} rejected"]
    common = set.intersection(*views.values())
    print(f"  airline + hotel collude, compare everything they saw: "
          f"{G if not common else R}{len(common)} values in common{X}")
    sm_air, did_air, _ = signed["did:web:air.example"]
    msg_h = hashlib.sha256(signing_bytes(sm_air)).hexdigest()
    print(f"  root origin asked for the airline's receipt -> "
          f"{pg.get(f'/v1/receipts/{msg_h}').status_code} (would link the identities)")
    y = next(iter(keys_from_document(res.resolve(root), root).values()))
    lk = pg.post("/v1/pseudonyms/link", json=ceremony.user_signed(
        dev, ceremony._cmd("link", counterparty="did:web:air.example"))).json()["link"]
    ok = verify_link(lk, y)
    print(f"  user proves the airline account is theirs: Y_c - Y = t·B -> "
          f"{G if ok else R}{ok}{X} (hotel account stays unlinked)")
    b = pg.post("/v1/disputes", json=ceremony.user_signed(
        dev, ceremony._cmd("dispute", msg_h=msg_h))).json()["bundle"]
    verdict, why = judge(b, sm_air, res.resolve(root)["ibtc"]["checkpoint"], root=(root, y),
                         device=dev.pubkey)
    print(f"  dispute on the airline purchase: {G}{verdict}{X} —{why.split('(', 1)[-1][:-1]}")
    pg.post("/v1/pseudonyms/revoke", json=ceremony.user_signed(
        dev, ceremony._cmd("pseudonym_revoke", counterparty="did:web:hotel.example")))
    sm_h, _, v_h = signed["did:web:hotel.example"]
    v_h._fetched_at = None
    print(f"  user retires only the hotel identity -> hotel verifier: "
          f"{v_h.verify(dict(sm_h), 'did:web:hotel.example').code}; "
          f"airline identity still {res.resolve(did_air)['ibtc']['status']}")
    if common or not ok or verdict != "authorized_by_intent":
        fails.append("scene8")
    return fails


if __name__ == "__main__":
    sys.exit(main())
