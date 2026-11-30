"""Signer-side credential lifecycle for the agent identity Y (Track 2 core).

Everything here changes *custody* of the identity while Y, the did:web document and every
verifier stay untouched:

  freeze / unfreeze   G stops co-signing: effective for the very next signature
  refresh             proactive share refresh: old shares (and the channel credentials
                      derived from them) become useless
  rotate_agent        replace a compromised A: G+R repair a share for a fresh instance,
                      then refresh all shares, so the attacker's s_A is worthless and the
                      attacker never sees a refresh delta
  device recovery     a lost K_U is replaced on R's authority after a time lock, during
                      which the old K_U can cancel
  expiry / renew      the identity lapses on its own (DID document `valid_until`) unless
                      the user's device renews it: a dead-man switch that bounds exposure
                      even if nobody notices a compromise
  revoke              the identity itself is retired; G never co-signs again and the
                      DID document says so

Ceremony steps are performed by a courier (the user's recovery tool); G only performs
its own share operations, and only inside a ceremony the user's device opened. G commits
its own refresh last, after A and R have proved possession of their new shares.
"""
from __future__ import annotations

import hashlib
import secrets
from typing import Any

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from ibtc_common.chanauth import role_proof_message
from ibtc_common.jcs import CanonError, parse
from ibtc_common.sidecar import SidecarError

NAMES = {"A": 1, "G": 2, "R": 3}


def frost_id_hex(name: str) -> str:
    """Serialized FROST(Ed25519) identifier: the scalar, 32 bytes little-endian."""
    return NAMES[name].to_bytes(32, "little").hex()


def shares_from_package(pkg: dict) -> dict[str, bytes]:
    vs = pkg.get("verifying_shares", {})
    return {n: bytes.fromhex(vs[frost_id_hex(n)]) for n in NAMES if frost_id_hex(n) in vs}


def commit_message(cid: str, party: str) -> bytes:
    return role_proof_message(f"commit:{party}", hashlib.sha256(cid.encode()).digest())


def fingerprint(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()[:16]


def register(app: FastAPI, ctx: Any) -> None:
    st, sc, cfg, log, now = ctx.st, ctx.sc, ctx.cfg, ctx.log, ctx.now
    lc = cfg.policy.get("lifecycle", {})
    ceremony_ttl = lc.get("ceremony_ttl_seconds", 600)
    device_delay = lc.get("device_recovery_delay_seconds", 86400)

    async def body_of(request: Request) -> dict:
        try:
            b = parse(await request.body())
        except CanonError:
            b = None
        return b if isinstance(b, dict) else {}

    def err(reason: str, code: int = 403) -> JSONResponse:
        return JSONResponse({"ok": False, "reason": reason}, code)

    def open_ceremony(cid: str, step: str) -> dict | JSONResponse:
        c = st.ceremony
        if c is None or c["id"] != cid:
            return err("no_such_ceremony", 404)
        if now() > c["expires"]:
            log({"t": "ceremony_expired", "cid": cid})
            st.ceremony = None
            return err("ceremony_expired")
        if step.startswith("repair") and c["op"] != "rotate_agent":
            return err("step_not_in_ceremony")
        return c

    # ------------------------------------------------------------ ceremonies

    @app.post("/v1/lifecycle/ceremonies")
    async def open_http(request: Request):
        return await run_in_threadpool(open_, await body_of(request))

    def open_(body: dict):
        with st.lock:
            if st.revoked:
                return err("revoked")
            cmd, e = ctx.verify_user_cmd(body, ("refresh", "rotate_agent"))
            if cmd is None:
                return e
            cid = secrets.token_urlsafe(12)
            st.ceremony = {"id": cid, "op": cmd["op"], "expires": now() + ceremony_ttl,
                           "deal": None}
            log({"t": "ceremony_opened", "cid": cid, "op": cmd["op"]})
            return {"ok": True, "ceremony_id": cid, "op": cmd["op"],
                    "expires": st.ceremony["expires"]}

    @app.post("/v1/lifecycle/{cid}/repair-part1")
    async def repair1_http(cid: str, request: Request):
        return await run_in_threadpool(repair1, cid, await body_of(request))

    def repair1(cid: str, body: dict):
        with st.lock:
            c = open_ceremony(cid, "repair")
            if isinstance(c, JSONResponse):
                return c
            if body.get("participant") != "A":
                return err("only_A_is_replaced", 400)
            try:
                deltas = sc.repair_part1(["G", "R"], "A")
            except SidecarError as e:
                return err(e.code, 400)
            return {"ok": True, "deltas": deltas}

    @app.post("/v1/lifecycle/{cid}/repair-part2")
    async def repair2_http(cid: str, request: Request):
        return await run_in_threadpool(repair2, cid, await body_of(request))

    def repair2(cid: str, body: dict):
        with st.lock:
            c = open_ceremony(cid, "repair")
            if isinstance(c, JSONResponse):
                return c
            try:
                return {"ok": True, "sigma": sc.repair_part2(body.get("deltas") or [])}
            except SidecarError as e:
                return err(e.code, 400)

    @app.post("/v1/lifecycle/{cid}/refresh-deal")
    async def deal_http(cid: str, request: Request):
        return await run_in_threadpool(deal, cid)

    def deal(cid: str):
        with st.lock:
            c = open_ceremony(cid, "refresh")
            if isinstance(c, JSONResponse):
                return c
            try:
                d = sc.refresh_deal()
            except SidecarError as e:
                return err(e.code, 400)
            c["deal"] = d          # G keeps its own zero share until commit
            return {"ok": True, "pubkey_package": d["pubkey_package"],
                    "zero_shares": {k: v for k, v in d["zero_shares"].items() if k != "G"}}

    @app.post("/v1/lifecycle/{cid}/commit")
    async def commit_http(cid: str, request: Request):
        return await run_in_threadpool(commit, cid, await body_of(request))

    def commit(cid: str, body: dict):
        with st.lock:
            c = open_ceremony(cid, "refresh")
            if isinstance(c, JSONResponse):
                return c
            if not c.get("deal"):
                return err("no_deal")
            pkg = c["deal"]["pubkey_package"]
            new = shares_from_package(pkg)
            proofs = body.get("proofs") or {}
            # A and R must already hold their refreshed shares, or G's commit would strand them.
            from .app import verify_ku
            for party in ("A", "R"):
                if not verify_ku(new[party], commit_message(cid, party), proofs.get(party)):
                    return err(f"missing_proof_{party}")
            try:
                sc.refresh_apply(c["deal"]["zero_shares"]["G"], pkg)
            except SidecarError as e:
                return err(e.code, 400)
            old = st.shares
            st.shares = sc.verifying_shares()
            assert st.shares == new
            log({"t": "shares_rotated", "cid": cid, "op": c["op"],
                 "old": {k: fingerprint(v) for k, v in old.items()},
                 "new": {k: fingerprint(v) for k, v in new.items()}})
            if ctx.reg.by_label:          # keep pairwise identities unlinkable across refresh
                log(ctx.reg.reslope())
            st.ceremony = None
            return {"ok": True, "shares": {k: fingerprint(v) for k, v in new.items()}}

    @app.post("/v1/lifecycle/{cid}/abort")
    async def abort_http(cid: str, request: Request):
        return await run_in_threadpool(abort, cid, await body_of(request))

    def abort(cid: str, body: dict):
        with st.lock:
            if not st.ceremony or st.ceremony["id"] != cid:
                return err("no_such_ceremony", 404)
            cmd, e = ctx.verify_user_cmd(body, ("abort_ceremony",))
            if cmd is None:
                return e
            log({"t": "ceremony_aborted", "cid": cid})
            st.ceremony = None
            return {"ok": True}

    # ------------------------------------------------------------ device recovery

    @app.post("/v1/lifecycle/device-recovery")
    async def recover_http(request: Request):
        return await run_in_threadpool(recover, await body_of(request))

    def recover(body: dict):
        """R authorises a new user-device key; it activates after a time lock."""
        with st.lock:
            if st.revoked:
                return err("revoked")
            cmd, who = ctx.verify_user_cmd(body, ("rotate_device",), allow_r=True)
            if cmd is None:
                return who
            if who != "R":
                return err("needs_recovery_share")
            pk = cmd.get("new_pubkey")
            if not isinstance(pk, str) or len(bytes.fromhex(pk)) != 32:
                return err("bad_pubkey", 400)
            at = now() + device_delay
            st.pending_device = {"pubkey": pk, "activate_at": at}
            log({"t": "device_recovery_pending", "pubkey": pk, "activate_at": at})
            return {"ok": True, "activate_at": at}

    @app.post("/v1/lifecycle/device-recovery/cancel")
    async def cancel_http(request: Request):
        return await run_in_threadpool(cancel, await body_of(request))

    def cancel(body: dict):
        """The current device vetoes a pending recovery (stolen R)."""
        with st.lock:
            cmd, who = ctx.verify_user_cmd(body, ("cancel_device_recovery",))
            if cmd is None:
                return who
            if not st.pending_device:
                return err("nothing_pending", 409)
            st.pending_device = None
            log({"t": "device_recovery_cancelled"})
            return {"ok": True}

    # ------------------------------------------------------------ expiry

    @app.post("/v1/lifecycle/renew")
    async def renew_http(request: Request):
        return await run_in_threadpool(renew, await body_of(request))

    def renew(body: dict):
        """Extend the identity's validity (also after it lapsed). Only the user's device:
        R alone cannot keep an identity alive, so a stolen R plus a lost device ends in
        expiry. Never beyond now + identity_validity_seconds; revocation stays final."""
        with st.lock:
            if st.revoked:
                return err("revoked")
            cmd, who = ctx.verify_user_cmd(body, ("renew",))
            if cmd is None:
                return who
            want = cmd.get("valid_until", now() + ctx.validity)
            if not isinstance(want, int) or want <= now():
                return err("bad_validity", 400)
            st.valid_until = min(want, now() + ctx.validity)
            log({"t": "renewed", "valid_until": st.valid_until})
            return {"ok": True, "valid_until": st.valid_until}

    # ------------------------------------------------------------ revocation

    @app.post("/v1/lifecycle/revoke")
    async def revoke_http(request: Request):
        return await run_in_threadpool(revoke, await body_of(request))

    def revoke(body: dict):
        """Retire the identity: by the user's device, or by R if the device is lost."""
        with st.lock:
            cmd, who = ctx.verify_user_cmd(body, ("revoke",), allow_r=True)
            if cmd is None:
                return who
            st.revoked, st.revoked_reason = True, str(cmd.get("reason", ""))[:200]
            st.ceremony = None
            log({"t": "revoked", "by": who, "reason": st.revoked_reason})
            return {"ok": True, "revoked": True}
