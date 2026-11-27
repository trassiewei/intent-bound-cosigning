"""G — the policy guard. Holds s_G (via its sidecar), K_U's public key, intents and budgets.

Security constraints enforced here (SPEC 「实现者须知」):
  3. round 2 only for the exact JCS(m) G approved (sidecar checks expected bytes)
  4. no LLM anywhere in the decision path
  5. user-device signatures are single-use
  6. Y is published at /.well-known/did.json on G's own origin
"""
from __future__ import annotations

import hashlib
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from ibtc_common.didweb import did_document
from ibtc_common.jcs import CanonError, jcs, parse
from ibtc_common.messages import key_id
from ibtc_common.sidecar import SidecarClient, SidecarError

from .audit import AuditError, AuditLog
from .policy import (
    AUTO,
    DENY,
    FROZEN,
    HUMAN,
    MESSAGE_MISMATCH,
    TIER_FORGED,
    Intent,
    IntentError,
    PolicyEngine,
    parse_intent,
)

ROOT = Path(__file__).resolve().parent.parent


async def strict_json(request: Request) -> Any:
    """Parse the raw body with IBTC's strict parser (rejects duplicate keys, floats, ...).

    FastAPI's default parser silently keeps the last duplicate key, which would let A
    and G disagree about what m says.
    """
    try:
        return parse(await request.body())
    except CanonError:
        return None


def load_yaml(p: Path) -> dict:
    return yaml.safe_load(p.read_text())


@dataclass
class GuardConfig:
    did: str = "did:web:localhost%3A8100"
    public_base_url: str = "http://localhost:8100"
    sidecar_url: str = "http://127.0.0.1:8101"
    policy: dict = field(default_factory=lambda: load_yaml(ROOT / "config/policy.yaml"))
    payees: dict = field(default_factory=lambda: load_yaml(ROOT / "config/payees.yaml"))
    ku_pub: bytes | None = None          # may also be registered via POST /v1/device
    clock: Callable[[], float] = time.time
    audit_path: Path | None = None       # None: in-memory chain only (tests)
    counter_path: Path | None = None     # monotonic counter (TPM stand-in)


@dataclass
class SignRequest:
    id: str
    m: dict
    msg: bytes
    status: str                   # approved | pending_human | signed | denied | expired
    reason: str | None = None
    reservation: tuple | None = None
    sid_g: str | None = None
    commitments_g: Any = None
    round1_at: float = 0.0
    tier_human: bool = False
    created: float = 0.0


class GuardState:
    def __init__(self):
        self.lock = threading.RLock()
        self.ku_pub: bytes | None = None
        self.intents: dict[str, Intent] = {}
        self.requests: dict[str, SignRequest] = {}
        self.used_device_sigs: set[str] = set()
        self.frozen = False
        self.frozen_reason: str | None = None


def create_app(cfg: GuardConfig | None = None, sidecar: SidecarClient | None = None) -> FastAPI:
    cfg = cfg or GuardConfig()
    sc = sidecar or SidecarClient(cfg.sidecar_url)
    y = sc.pubkey()
    kid = key_id(y)
    st = GuardState()
    st.ku_pub = cfg.ku_pub
    engine = PolicyEngine(cfg.policy, cfg.payees, kid)
    ttl = cfg.policy.get("g_session_ttl_seconds", 60)
    audit = AuditLog(cfg.audit_path, cfg.counter_path)
    try:
        _replay(st, audit.load())
    except AuditError as e:   # tampered or rolled-back state: fail closed
        st.frozen, st.frozen_reason = True, f"audit: {e}"

    app = FastAPI(title="IBTC Guard")
    app.state.guard = st
    app.state.engine = engine
    app.state.cfg = cfg
    app.state.audit = audit

    def now() -> int:
        return int(cfg.clock())

    def log(event: dict) -> None:
        audit.append(event, now())

    def release(r: SignRequest, status: str, reason: str | None) -> None:
        r.status = status
        if reason:
            r.reason = reason
        if r.reservation is not None:
            engine.rollback(st.intents, r.reservation)
            log({"t": "release", "rid": r.id, "reason": reason or status})
            r.reservation = None

    def expire_stale() -> None:
        t = cfg.clock()
        for rid in list(st.requests):
            r = st.requests[rid]
            if r.status == "approved" and r.round1_at and t - r.round1_at > ttl:
                release(r, "expired", "expired")
            elif r.status in ("signed", "denied", "expired") and t - r.created > 3600:
                del st.requests[rid]

    def g_round1(r: SignRequest) -> None:
        r.sid_g, r.commitments_g = sc.round1()
        r.round1_at = cfg.clock()

    # ------------------------------------------------------------ identity

    @app.get("/.well-known/did.json")
    def did_json():
        return did_document(cfg.did, y, status="active")

    @app.get("/v1/status")
    def status():
        return {"frozen": st.frozen, "frozen_reason": st.frozen_reason,
                "audit_seq": len(audit.entries), "audit_head": audit.head}

    @app.post("/v1/device")
    def register_device(body: dict):
        pk = bytes.fromhex(body.get("pubkey_hex", ""))
        if len(pk) != 32:
            raise HTTPException(400, "bad_pubkey")
        with st.lock:
            if st.ku_pub is not None and st.ku_pub != pk:
                raise HTTPException(409, "device_already_registered")
            if st.ku_pub is None:
                st.ku_pub = pk
                log({"t": "device", "pubkey": pk.hex()})
        return {"ok": True}

    # ------------------------------------------------------------ intents

    @app.post("/v1/intents")
    async def submit_intent_http(request: Request):
        env = await strict_json(request)
        if not isinstance(env, dict):
            return JSONResponse({"reason": "bad_envelope"}, status_code=403)
        return await run_in_threadpool(submit_intent, env)

    def submit_intent(env: dict):
        with st.lock:
            try:
                it = parse_intent(env, st.ku_pub)
            except IntentError as e:
                return JSONResponse({"reason": str(e)}, status_code=403)
            if it.intent_id in st.intents:
                return JSONResponse({"reason": "duplicate_intent"}, status_code=403)
            st.intents[it.intent_id] = it
            log({"t": "intent", "intent_id": it.intent_id, "allowed": it.allowed,
                 "window": {"nbf": it.nbf, "exp": it.exp}})
        return {"intent_id": it.intent_id}

    # ------------------------------------------------------------ signing

    @app.post("/v1/sign-requests")
    async def sign_request_http(request: Request):
        body = await strict_json(request)
        return await run_in_threadpool(sign_request, body if isinstance(body, dict) else {})

    def sign_request(body: dict):
        m = body.get("m")
        try:
            msg = jcs({k: v for k, v in m.items() if k != "sig"}) if isinstance(m, dict) else None
        except CanonError:
            msg = None
        with st.lock:
            expire_stale()
            if msg is None:
                return JSONResponse({"status": "denied", "reason": "schema_unknown"}, 403)
            d = engine.evaluate(m, st.intents, now(), st.frozen)
            rid = secrets.token_urlsafe(16)
            r = SignRequest(rid, m, msg, status="denied", reason=d.reason,
                            reservation=d.reservation, created=cfg.clock())
            msg_h = hashlib.sha256(msg).hexdigest()
            if d.kind == DENY:
                log({"t": "deny", "msg_h": msg_h, "reason": d.reason})
                return JSONResponse({"status": "denied", "reason": d.reason}, 403)
            if d.kind == AUTO:
                r.status = "approved"
                st.requests[rid] = r
                iid, idx, value = d.reservation
                log({"t": "reserve", "rid": rid, "intent_id": iid, "idx": idx,
                     "value": value, "msg_h": msg_h})
                try:
                    g_round1(r)
                except SidecarError:
                    release(r, "denied", "sidecar_error")
                    return JSONResponse({"status": "denied", "reason": "sidecar_error"}, 503)
                return {"status": "approved", "request_id": rid, "commitments": r.commitments_g}
            assert d.kind == HUMAN
            r.status = "pending_human"
            r.tier_human = m.get("tier") == "human"
            st.requests[rid] = r
            log({"t": "pending_human", "rid": rid, "msg_h": msg_h, "reason": d.reason})
            return JSONResponse({
                "status": "needs_human", "request_id": rid, "reason": d.reason,
                "approve_url": f"{cfg.public_base_url}/approve/{rid}",
            }, 202)

    @app.get("/v1/sign-requests/{rid}")
    def sign_request_status(rid: str):
        with st.lock:
            expire_stale()
            r = st.requests.get(rid)
            if r is None:
                raise HTTPException(404, "unknown_request")
            out = {"status": r.status, "request_id": rid}
            if r.reason:
                out["reason"] = r.reason
            if r.status == "approved":
                if r.sid_g is None:   # human-approved: round 1 happens now, nonce fresh
                    g_round1(r)
                out["commitments"] = r.commitments_g
            return out

    @app.post("/v1/sign-requests/{rid}/round2")
    def sign_round2(rid: str, body: dict):
        with st.lock:
            expire_stale()
            r = st.requests.get(rid)
            if r is None:
                raise HTTPException(404, "unknown_request")
            if st.frozen:
                return JSONResponse({"status": "denied", "reason": FROZEN}, 403)
            if r.status != "approved" or r.sid_g is None:
                if r.tier_human and r.status == "pending_human":
                    log({"t": "alert", "rid": rid, "reason": TIER_FORGED})
                    return JSONResponse({"status": "denied", "reason": TIER_FORGED}, 403)
                return JSONResponse({"status": "denied",
                                     "reason": r.reason or "not_approved"}, 403)
            sid, r.sid_g = r.sid_g, None        # one round-2 attempt per G session
            try:
                share = sc.round2(sid, body.get("signing_package"), r.msg)
            except SidecarError as e:
                reason = MESSAGE_MISMATCH if e.code in (
                    "message_mismatch", "commitment_mismatch", "bad_signing_package") else e.code
                release(r, "denied", reason)
                log({"t": "alert", "rid": rid, "reason": reason})
                return JSONResponse({"status": "denied", "reason": reason}, 403)
            # Conservative: counted as spent once G releases its share (R6).
            r.status = "signed"
            r.reservation = None
            log({"t": "signed", "rid": rid, "msg_h": hashlib.sha256(r.msg).hexdigest()})
            return {"signature_share": share}

    return app


def _replay(st: GuardState, events: list[dict]) -> None:
    """Rebuild device key, intents and budget counters from the verified audit chain."""
    open_res: dict[str, tuple] = {}
    for ev in events:
        t = ev.get("t")
        if t == "device":
            st.ku_pub = bytes.fromhex(ev["pubkey"])
        elif t == "intent":
            st.intents[ev["intent_id"]] = Intent(ev["intent_id"], ev["allowed"],
                                                 ev["window"]["nbf"], ev["window"]["exp"])
        elif t == "reserve":
            it = st.intents[ev["intent_id"]]
            it.spent[ev["idx"]] += ev["value"]
            it.count[ev["idx"]] += 1
            open_res[ev["rid"]] = (ev["intent_id"], ev["idx"], ev["value"])
        elif t == "release" and ev["rid"] in open_res:
            PolicyEngine.rollback(st.intents, open_res.pop(ev["rid"]))
        elif t == "signed":
            open_res.pop(ev["rid"], None)
        elif t == "freeze":
            st.frozen, st.frozen_reason = True, ev.get("reason")
    # Reservations open at shutdown stay counted (conservative, R6): G's nonces died with
    # the process so they can never complete, but over-counting only means asking the user.
