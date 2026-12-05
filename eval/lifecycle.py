"""Track-2 experiments: signer-side lifecycle and accountability.

E1 revocation exposure: after the user revokes the agent identity at t=0, an attacker
   who holds the agent platform's signing material tries to sign a fresh action every
   second for two hours. We count what an honest verifier accepts.
   - Ours: G refuses to co-sign, so the attacker cannot produce any new signature, under
     any verifier caching policy (real stack).
   - Key-on-platform (B1/B4-style key distribution via a DID document with a status
     field): new signatures keep verifying until the verifier refreshes the document.
     Simulated with the same Verifier code and several refresh policies, including
     soft-fail (keep the cached key when the status fetch fails / is blocked).
   - Short-lived credential: the platform key is certified by an issuer for 5 minutes at
     a time and there is no status check; revoking stops issuance, but the credential the
     attacker already holds (worst case: issued just before t=0) stays valid until it
     expires.
E2 compromise recovery: wall time of the refresh / rotate-agent ceremonies on the real
   sidecars, and what verifiers have to do (nothing) — vs re-keying a platform key.
E3 accountability: receipt and dispute-bundle cost; strict-receipt verifiers vs
   signatures produced outside the user's log.
E4 pairwise identities: what colluding merchants can link (root identity vs one derived
   identity per merchant), co-signing overhead, link-proof and dispute cost.
"""
from __future__ import annotations

import hashlib
import json
import statistics
import time
from pathlib import Path

from fastapi.testclient import TestClient
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey

from agent_signer.app import AgentConfig, AgentSigner
from arbiter.judge import judge
from baselines.base import AIR, PAYEES, payment
from guard.app import GuardConfig, create_app
from ibtc_common.didweb import DidWebResolver, did_document, document_status
from ibtc_common.jcs import jcs
from ibtc_common.messages import attach_sig, build_message, key_id, signing_bytes
from ibtc_common.sidecar import OfflineShare, SidecarClient
from recovery import ceremony
from user_device.device import UserDevice
from verifier.lib import Verifier

from .procs import SidecarProc

GUARD_DID = "did:web:localhost%3A8100"
AGENT_DID = "did:web:agent.example"
T0 = 1795300000
HORIZON = 2 * 3600
CRED_LIFETIME = 300          # short-lived credential baseline (5 minutes)


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t


class StaticDid:
    """A DID document whose status the owner flips; optionally unreachable (blocked)."""

    def __init__(self, did, y):
        self.did, self.y, self.status, self.blocked, self.fetches = did, y, "active", False, 0

    def resolve(self, did):
        self.fetches += 1
        if self.blocked:
            raise ValueError("unreachable")
        return did_document(self.did, self.y, status=self.status)

    def fetch(self, did, url):
        raise ValueError("no receipts")


class SoftFailVerifier(Verifier):
    """Keeps using the cached key when the DID document cannot be fetched (soft-fail)."""

    def refresh_keys(self):
        try:
            doc = self.resolver.resolve(self.trusted_dids[0])
        except ValueError:
            self._fetched_at = self.clock()
            return
        if document_status(doc) == "active":
            self._keys = {key_id(self.resolver.y): self.resolver.y}
        else:
            self._keys, self._revoked = {}, {key_id(self.resolver.y)}
        self._fetched_at = self.clock()


def _ours_stack(keys: Path, a_url: str, g_url: str, clock, policy_lenient=True):
    cfg = GuardConfig(clock=clock, payees=PAYEES)
    cfg.policy["human"] = {**cfg.policy["human"], "max_pending": 10**6}
    cfg.policy["rate_limit"] = {"per_verifier_per_minute": 10**6}
    g_sc, a_sc = SidecarClient(g_url), SidecarClient(a_url)
    app = create_app(cfg, sidecar=g_sc)
    guard = TestClient(app)
    dev = UserDevice.generate()
    guard.post("/v1/device", json={"pubkey_hex": dev.pubkey.hex()})
    env = {"intent_id": "int-lc", "allowed": [{"type": "payment", "payees": [AIR],
           "max_total": {"value": 10**12, "currency": "USD"}, "max_count": 10**7}],
           "window": {"nbf": clock() - 60, "exp": clock() + 10**6}}
    guard.post("/v1/intents", json=dev.sign_envelope(env))
    agent = AgentSigner(AgentConfig(clock=clock), sidecar=a_sc, guard=guard)
    resolver = DidWebResolver(clients={GUARD_DID: guard})
    return app, guard, dev, agent, resolver, a_sc, g_sc


# ------------------------------------------------------------------ E1


def revocation_exposure(a, g, keys: Path) -> tuple[list[dict], list[dict]]:
    rows, series = [], []
    # Ours: real guard; the attacker owns A (its sidecar and its LLM-facing API).
    clock = Clock()
    _app, guard, dev, agent, resolver, *_ = _ours_stack(keys, a.url, g.url, clock)
    for policy, ttl in (("ttl=60s", 60), ("ttl=1h", 3600), ("ttl=24h", 86400)):
        v = Verifier(AIR, [GUARD_DID], resolver=resolver, clock=clock, key_ttl=ttl)
        assert v.verify(agent.request_action(payment(AIR, 1, ref=f"w{ttl}"), AIR)[
            "signed_message"], AIR).ok
    t_revoke = clock()
    ceremony.revoke(guard, "stolen", dev=dev, clock=clock)
    accepted = attempts = 0
    for s in range(HORIZON):
        clock.t = t_revoke + s + 1
        attempts += 1
        out = agent.request_action(payment(AIR, 1, ref=f"r{s}"), AIR)
        accepted += out["status"] == "signed"
    rows.append({"scheme": "Ours", "verifier_policy": "any", "attempts": attempts,
                 "accepted_new_signatures": accepted, "exposure_s": 0,
                 "note": "G refuses to co-sign; pre-revocation signatures expire within 300 s"})
    series.append({"scheme": "Ours", "policy": "any", "t": [0, HORIZON], "accepted": [0, 0]})

    # Key on the agent platform, verifier learns revocation from the DID document.
    for policy, ttl, soft in (("ttl=60s", 60, False), ("ttl=1h", 3600, False),
                              ("ttl=24h", 86400, False), ("soft-fail (status blocked)",
                                                          3600, True)):
        clock = Clock()
        sk = SigningKey.generate()
        y = sk.verify_key.encode()
        doc = StaticDid(AGENT_DID, y)
        cls = SoftFailVerifier if soft else Verifier
        v = cls(AIR, [AGENT_DID], resolver=doc, clock=clock, key_ttl=ttl)
        doc.y = y

        def forge(ref, sk=sk, y=y, clock=clock):
            m = build_message(payment(AIR, 1, ref=ref), AIR, key_id(y), iat=int(clock()))
            return attach_sig(m, sk.sign(signing_bytes(m)).signature)
        # warm-up: the verifier has fetched the document at some point before t=0
        clock.t = T0 - (ttl // 2)
        assert v.verify(forge("warm"), AIR).ok
        clock.t = T0
        doc.status = "revoked"
        if soft:
            doc.blocked = True               # attacker blocks the status fetch
        accepted, t_axis, acc_axis, last = 0, [0], [0], None
        for s in range(HORIZON):
            clock.t = T0 + s + 1
            if v.verify(forge(f"r{s}"), AIR).ok:
                accepted += 1
                last = s + 1
            if s % 60 == 59:
                t_axis.append(s + 1)
                acc_axis.append(accepted)
        rows.append({"scheme": "key-on-platform", "verifier_policy": policy,
                     "attempts": HORIZON, "accepted_new_signatures": accepted,
                     "exposure_s": last or 0,
                     "note": "attacker keeps signing until the verifier refreshes the DID doc"})
        series.append({"scheme": "key-on-platform", "policy": policy, "t": t_axis,
                       "accepted": acc_axis})

    # Short-lived credential: issuer-signed {key, exp}; revocation = no further issuance.
    clock = Clock()
    issuer, sk = SigningKey.generate(), SigningKey.generate()
    y = sk.verify_key.encode()
    v = Verifier(AIR, [AGENT_DID], resolver=StaticDid(AGENT_DID, y), clock=clock,
                 key_ttl=10**9)
    cred = {"key": y.hex(), "exp": T0 + CRED_LIFETIME}       # issued at t=0 (worst case)
    cred_sig = issuer.sign(jcs(cred)).signature

    def accepts(sm, c=cred, sig=cred_sig) -> bool:
        try:
            issuer.verify_key.verify(jcs(c), sig)
        except BadSignatureError:
            return False
        return clock() < c["exp"] and bytes.fromhex(c["key"]) == y and v.verify(sm, AIR).ok

    accepted, t_axis, acc_axis, last = 0, [0], [0], None
    for s in range(HORIZON):
        clock.t = T0 + s + 1
        m = build_message(payment(AIR, 1, ref=f"c{s}"), AIR, key_id(y), iat=int(clock()))
        if accepts(attach_sig(m, sk.sign(signing_bytes(m)).signature)):
            accepted += 1
            last = s + 1
        if s % 60 == 59:
            t_axis.append(s + 1)
            acc_axis.append(accepted)
    rows.append({"scheme": "short-lived-credential", "verifier_policy": "5 min credential",
                 "attempts": HORIZON, "accepted_new_signatures": accepted,
                 "exposure_s": last or 0,
                 "note": "issuance stops at revocation; the held credential lives on"})
    series.append({"scheme": "short-lived-credential", "policy": "5 min credential",
                   "t": t_axis, "accepted": acc_axis})
    return rows, series


# ------------------------------------------------------------------ E2


def recovery_cost(keys: Path, work: Path, n: int = 10) -> list[dict]:
    rows = []
    a = SidecarProc("agent", keys / "agent/key_package.json", keys / "agent/pubkey_package.json",
                    work)
    g = SidecarProc("guard", keys / "guard/key_package.json", keys / "guard/pubkey_package.json",
                    work)
    try:
        clock = Clock()
        _app, guard, dev, agent, resolver, a_sc, _g_sc = _ours_stack(keys, a.url, g.url, clock)
        r = OfflineShare(keys / "offline/key_package_R.json", keys / "offline/pubkey_package.json")
        v = Verifier(AIR, [GUARD_DID], resolver=resolver, clock=clock, key_ttl=10**9)
        assert v.verify(agent.request_action(payment(AIR, 1, ref="pre"), AIR)[
            "signed_message"], AIR).ok
        y0 = a_sc.pubkey()
        refresh_ms, rotate_ms = [], []
        for i in range(n):
            t = time.perf_counter()
            ceremony.refresh(guard, dev, a_sc, r, clock=clock)
            refresh_ms.append((time.perf_counter() - t) * 1000)
        procs = []
        for i in range(n):
            d = work / f"newA{i}"
            d.mkdir()
            (d / "pubkey_package.json").write_bytes((keys / "guard/pubkey_package.json")
                                                    .read_bytes())
            p = SidecarProc("agent", d / "key_package.json", d / "pubkey_package.json", work)
            procs.append(p)
            new_a = SidecarClient(p.url)
            t = time.perf_counter()
            ceremony.rotate_agent(guard, dev, new_a, r, clock=clock)
            rotate_ms.append((time.perf_counter() - t) * 1000)
            agent = AgentSigner(AgentConfig(clock=clock), sidecar=new_a, guard=guard)
        assert new_a.pubkey() == y0
        ok = v.verify(agent.request_action(payment(AIR, 1, ref="post"), AIR)["signed_message"],
                      AIR).ok
        for p in procs:
            p.stop()
        rows += [
            {"scheme": "Ours", "operation": "proactive refresh", "n": n,
             "p50_ms": round(statistics.median(refresh_ms), 1),
             "max_ms": round(max(refresh_ms), 1), "identity_changed": False,
             "verifier_actions": 0, "stolen_share_usable_after": False,
             "verifier_still_accepts": ok},
            {"scheme": "Ours", "operation": "replace compromised A (repair+refresh)", "n": n,
             "p50_ms": round(statistics.median(rotate_ms), 1),
             "max_ms": round(max(rotate_ms), 1), "identity_changed": False,
             "verifier_actions": 0, "stolen_share_usable_after": False,
             "verifier_still_accepts": ok},
            {"scheme": "key-on-platform", "operation": "re-key + update DID doc", "n": 0,
             "p50_ms": "", "max_ms": "", "identity_changed": True,
             "verifier_actions": "1 re-fetch per verifier (or re-registration if pinned)",
             "stolen_share_usable_after": "until each verifier refreshes (see E1)",
             "verifier_still_accepts": "after refresh"},
        ]
    finally:
        a.stop()
        g.stop()
    return rows


# ------------------------------------------------------------------ E3


def accountability(a, g, keys: Path, n: int = 100) -> list[dict]:
    clock = Clock()
    app, guard, dev, agent, resolver, a_sc, g_sc = _ours_stack(keys, a.url, g.url, clock)
    strict = Verifier(AIR, [GUARD_DID], resolver=resolver, clock=clock, require_receipt=True)
    lenient = Verifier(AIR, [GUARD_DID], resolver=resolver, clock=clock)
    # shadow guard: same G share, but not the user's published log (A+R bypass analogue)
    scfg = GuardConfig(clock=clock, payees=PAYEES)
    scfg.policy["rate_limit"] = {"per_verifier_per_minute": 10**6}
    shadow = TestClient(create_app(scfg, sidecar=g_sc))
    shadow.post("/v1/device", json={"pubkey_hex": dev.pubkey.hex()})
    shadow.post("/v1/intents", json=dev.sign_envelope({
        "intent_id": "int-sh", "allowed": [{"type": "payment", "payees": [AIR],
        "max_total": {"value": 10**12, "currency": "USD"}, "max_count": 10**7}],
        "window": {"nbf": clock() - 60, "exp": clock() + 10**6}}))
    outsider = AgentSigner(AgentConfig(clock=clock), sidecar=a_sc, guard=shadow)

    in_log = {"strict": 0, "lenient": 0}
    out_log = {"strict": 0, "lenient": 0}
    receipt_ms, receipt_bytes, bundle_bytes, judge_ms, verdicts = [], [], [], [], []
    for i in range(n):
        clock.t += 1
        sm = agent.request_action(payment(AIR, 100 + i, ref=f"in{i}"), AIR)["signed_message"]
        msg_h = hashlib.sha256(signing_bytes(sm)).hexdigest()
        t = time.perf_counter()
        in_log["strict"] += strict.verify(dict(sm), AIR).ok
        receipt_ms.append((time.perf_counter() - t) * 1000)
        in_log["lenient"] += lenient.verify(dict(sm), AIR).ok
        receipt_bytes.append(len(jcs(guard.get(f"/v1/receipts/{msg_h}").json())))
        sm2 = outsider.request_action(payment(AIR, 100 + i, ref=f"out{i}"), AIR)[
            "signed_message"]
        out_log["strict"] += strict.verify(dict(sm2), AIR).ok
        out_log["lenient"] += lenient.verify(dict(sm2), AIR).ok
        if i % 10 == 0:
            body = ceremony.user_signed(dev, ceremony._cmd("dispute", clock, msg_h=msg_h))
            b = guard.post("/v1/disputes", json=body).json()["bundle"]
            bundle_bytes.append(len(json.dumps(b)))
            cp = guard.get("/.well-known/did.json").json()["ibtc"]["checkpoint"]
            t = time.perf_counter()
            verdicts.append(judge(b, sm, cp, device=dev.pubkey)[0])
            judge_ms.append((time.perf_counter() - t) * 1000)
    log_size = len(app.state.audit.entries)
    # Fork detection: a verifier that has seen the user's log is later shown a different
    # history under the same DID and share (the shadow guard), and vice versa.
    detected, cons_bytes = 0, []
    trials = 20
    for i in range(trials):
        first, second = (guard, shadow) if i % 2 == 0 else (shadow, guard)
        signer = agent if second is guard else outsider
        res = DidWebResolver(clients={GUARD_DID: first})
        v = Verifier(AIR, [GUARD_DID], resolver=res, clock=clock, require_receipt=True)
        warm = (outsider if first is shadow else agent).request_action(
            payment(AIR, 1, ref=f"fw{i}"), AIR)["signed_message"]
        v.verify(dict(warm), AIR)
        res._clients[GUARD_DID] = second
        sm = signer.request_action(payment(AIR, 1, ref=f"fs{i}"), AIR)["signed_message"]
        detected += v.verify(dict(sm), AIR).code == "log_fork"
    for i in range(20):   # honest growth: consistency proof size between checkpoints
        old = guard.get("/v1/transparency/checkpoint").json()["size"]
        agent.request_action(payment(AIR, 1, ref=f"cg{i}"), AIR)
        new = guard.get("/v1/transparency/checkpoint").json()["size"]
        cons_bytes.append(len(jcs(guard.get(
            f"/v1/transparency/consistency?first={old}&second={new}").json())))
    return [
        {"metric": "forked log shown to a strict verifier, detected",
         "value": f"{detected}/{trials}"},
        {"metric": "consistency proof size, bytes (median)",
         "value": statistics.median(cons_bytes)},
        {"metric": "signatures in user's log accepted (strict)", "value": f"{in_log['strict']}/{n}"},
        {"metric": "signatures in user's log accepted (lenient)", "value": f"{in_log['lenient']}/{n}"},
        {"metric": "signatures outside user's log accepted (strict)", "value": f"{out_log['strict']}/{n}"},
        {"metric": "signatures outside user's log accepted (lenient)", "value": f"{out_log['lenient']}/{n}"},
        {"metric": "strict verify incl. receipt fetch, p50 ms (in-process G)",
         "value": round(statistics.median(receipt_ms), 2)},
        {"metric": "receipt size, bytes (median)", "value": statistics.median(receipt_bytes)},
        {"metric": "dispute bundle size, bytes (median)", "value": statistics.median(bundle_bytes)},
        {"metric": "arbiter judge time, p50 ms", "value": round(statistics.median(judge_ms), 2)},
        {"metric": "arbiter verdicts", "value": ";".join(sorted(set(verdicts)))},
        {"metric": "audit log entries at end", "value": log_size},
    ]


# ------------------------------------------------------------------ E4


def pairwise(a, g, keys: Path, merchants: int = 20, n: int = 100) -> list[dict]:
    """Pairwise identities: what K colluding merchants can link, and what it costs."""
    from itertools import combinations

    from ibtc_common.didweb import keys_from_document
    from ibtc_common.pairwise import verify_link

    names = {f"did:web:m{i}.example": f"Merchant {i}" for i in range(merchants)}
    payees = {d: {"name": nm, "class": "retail"} for d, nm in names.items()}

    def stack(pw: bool):
        clock = Clock()
        cfg = GuardConfig(clock=clock, payees=payees)
        cfg.policy["human"] = {**cfg.policy["human"], "max_pending": 10**6}
        cfg.policy["rate_limit"] = {"per_verifier_per_minute": 10**6}
        cfg.policy["identity"] = {"pairwise": pw}
        app = create_app(cfg, sidecar=SidecarClient(g.url))
        guard = TestClient(app)
        dev = UserDevice.generate()
        guard.post("/v1/device", json={"pubkey_hex": dev.pubkey.hex()})
        guard.post("/v1/intents", json=dev.sign_envelope({
            "intent_id": "int-pw", "allowed": [{"type": "payment", "payee_class": "retail",
            "max_total": {"value": 10**12, "currency": "USD"}, "max_count": 10**7}],
            "window": {"nbf": clock() - 60, "exp": clock() + 10**6}}))
        agent = AgentSigner(AgentConfig(clock=clock), sidecar=SidecarClient(a.url), guard=guard)
        return clock, app, guard, dev, agent, DidWebResolver(clients={GUARD_DID: guard})

    def pay(d, i):
        return {"schema": "ibtc/payment@1", "type": "payment",
                "payee": {"id": d, "verified_name": names[d]},
                "amount": {"value": 100 + i, "currency": "USD"}, "ref": f"o{i}"}

    def view(resolver, out):
        """Everything a merchant learns about its customer that could link: the signed
        message's key, the DID, and from the DID document the key, expiry, checkpoint,
        verifying shares and every difference between published points."""
        from nacl.bindings import crypto_core_ed25519_sub as sub
        sm, did = out["signed_message"], out["signer_did"]
        doc = resolver.resolve(did)
        y = next(iter(keys_from_document(doc, did).values()))
        sh = [bytes.fromhex(v) for v in doc["ibtc"]["shares"].values()]
        return ({sm["key_id"], did, y.hex(), doc["ibtc"]["checkpoint"]["root"],
                 doc["ibtc"]["checkpoint"]["sig"], str(doc["ibtc"].get("valid_until"))}
                - {"None"}) | {v.hex() for v in sh} | {sub(v, y).hex() for v in sh} \
            | {sub(v, w).hex() for v in sh for w in sh if v != w}

    rows, linked, lat = [], {}, {}
    for mode in (False, True):
        clock, app, guard, dev, agent, resolver = stack(mode)
        views, first_ms, ms = [], [], []
        for j, d in enumerate(names):
            clock.t += 1
            t = time.perf_counter()
            out = agent.request_action(pay(d, j), d)
            first_ms.append((time.perf_counter() - t) * 1000)
            views.append(view(resolver, out))
        for i in range(n):
            clock.t += 1
            d = list(names)[i % merchants]
            t = time.perf_counter()
            out = agent.request_action(pay(d, i), d)
            ms.append((time.perf_counter() - t) * 1000)
        assert out["status"] == "signed"
        pairs = list(combinations(range(merchants), 2))
        linked[mode] = sum(1 for x, y in pairs if views[x] & views[y])
        lat[mode] = (statistics.median(first_ms), statistics.median(ms))
        label = "pairwise" if mode else "root"
        rows += [
            {"metric": f"{label}: merchant pairs sharing an identifier (of {len(pairs)})",
             "value": linked[mode]},
            {"metric": f"{label}: co-sign p50 ms, first contact", "value": round(lat[mode][0], 2)},
            {"metric": f"{label}: co-sign p50 ms, returning", "value": round(lat[mode][1], 2)},
            {"metric": f"{label}: customer DID document, bytes",
             "value": len(jcs(resolver.resolve(out["signer_did"])))},
        ]
        if mode:
            d = next(iter(names))
            v = Verifier(d, [agent.identity(d)["did"]], resolver=resolver, clock=clock,
                         require_receipt=True)
            sv = []
            for i in range(n):
                clock.t += 1
                sm = agent.request_action(pay(d, 1000 + i), d)["signed_message"]
                t = time.perf_counter()
                assert v.verify(dict(sm), d).ok
                sv.append((time.perf_counter() - t) * 1000)
            y = next(iter(keys_from_document(resolver.resolve(GUARD_DID), GUARD_DID).values()))
            body = ceremony.user_signed(dev, ceremony._cmd("link", clock, counterparty=d))
            lk = guard.post("/v1/pseudonyms/link", json=body).json()
            t = time.perf_counter()
            ok = all(verify_link(lk["link"], y) for _ in range(100))
            link_us = (time.perf_counter() - t) * 1e4
            msg_h = hashlib.sha256(signing_bytes(sm)).hexdigest()
            b = guard.post("/v1/disputes", json=ceremony.user_signed(
                dev, ceremony._cmd("dispute", clock, msg_h=msg_h))).json()["bundle"]
            cp = guard.get("/.well-known/did.json").json()["ibtc"]["checkpoint"]
            rows += [
                {"metric": "pairwise: strict verify p50 ms (own log, receipt + consistency)",
                 "value": round(statistics.median(sv), 2)},
                {"metric": "pairwise: link proof size, bytes (incl. root-log inclusion)",
                 "value": len(jcs({k: lk[k] for k in ("link", "record")}))},
                {"metric": "pairwise: link proof verify, us", "value": round(link_us, 1)},
                {"metric": "pairwise: link proof valid", "value": ok},
                {"metric": "pairwise: dispute verdict",
                 "value": judge(b, sm, cp, root=(GUARD_DID, y), device=dev.pubkey,
                                registry=payees)[0]},
                {"metric": "pairwise: identities kept by G / share refreshes needed",
                 "value": f"{len(app.state.pseudonyms.by_label)} / 1"},
            ]
    return rows
