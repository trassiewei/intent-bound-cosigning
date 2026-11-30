"""G — the policy guard. Holds s_G (via its sidecar), K_U's public key, intents and budgets.

Security constraints enforced here (SPEC 「实现者须知」):
  3. round 2 only for the exact JCS(m) G approved (sidecar checks expected bytes)
  4. no LLM anywhere in the decision path
  5. user-device signatures are single-use
  6. Y is published at /.well-known/did.json on G's own origin
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import yaml
from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from ibtc_common.chanauth import HEADER as AUTH_HEADER
from ibtc_common.chanauth import ShareAuthVerifier, role_proof_message
from ibtc_common.checkpoint import checkpoint_message, publish_shares
from ibtc_common.didweb import did_document
from ibtc_common.jcs import CanonError, jcs, parse
from ibtc_common.messages import approval_digest, key_id
from ibtc_common.sidecar import SidecarClient, SidecarError

from . import render
from .audit import AuditError, AuditLog
from .policy import (
    AUTO,
    DENY,
    FROZEN,
    HUMAN,
    MESSAGE_MISMATCH,
    RATE_LIMITED,
    TIER_FORGED,
    Intent,
    IntentError,
    PolicyEngine,
    envelope_digest,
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
    require_agent_auth: bool = True      # A must prove possession of s_A on every call
    tls_required: bool = False           # agent/ceremony endpoints only over (m)TLS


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
    pseudonym: Any = None         # pairwise identity signing this request (None: Y)
    tweak: tuple | None = None    # its (t, a) snapshot: A and G must use the same one


class GuardState:
    def __init__(self):
        self.lock = threading.RLock()
        self.ku_pub: bytes | None = None
        self.intents: dict[str, Intent] = {}
        self.requests: dict[str, SignRequest] = {}
        self.used_device_sigs: set[str] = set()
        self.frozen = False
        self.frozen_reason: str | None = None
        self.consecutive_rejects = 0
        self.used_cmd_nonces: set[str] = set()
        self.drafts: dict[str, dict] = {}
        self.revoked = False                       # identity revoked (permanent)
        self.revoked_reason: str | None = None
        self.ceremony: dict | None = None          # open lifecycle ceremony
        self.pending_device: dict | None = None    # time-locked K_U recovery
        self.shares: dict[str, bytes] = {}         # public verifying shares (A, G, R)
        self.valid_until: int | None = None        # identity expiry (renewed by K_U)


def create_app(cfg: GuardConfig | None = None, sidecar: SidecarClient | None = None) -> FastAPI:
    cfg = cfg or GuardConfig()
    sc = sidecar or SidecarClient(cfg.sidecar_url)
    y = sc.pubkey()
    kid = key_id(y)
    st = GuardState()
    st.ku_pub = cfg.ku_pub
    st.shares = sc.verifying_shares()
    chan = ShareAuthVerifier(cfg.clock)
    engine = PolicyEngine(cfg.policy, cfg.payees, kid)
    ttl = cfg.policy.get("g_session_ttl_seconds", 60)
    audit = AuditLog(cfg.audit_path, cfg.counter_path)
    from .pairwise import Registry
    reg = Registry(cfg.did, y)
    pairwise = bool(cfg.policy.get("identity", {}).get("pairwise", False))
    lc = cfg.policy.get("lifecycle", {})
    validity = int(lc.get("identity_validity_seconds", 90 * 86400))
    try:
        _replay(st, audit.load())
        reg.replay(audit.entries)
    except AuditError as e:   # tampered or rolled-back state: fail closed
        st.frozen, st.frozen_reason = True, f"audit: {e}"
    if st.valid_until is None and st.ku_pub is not None:   # log predates expiry support
        st.valid_until = int(cfg.clock()) + validity

    app = FastAPI(title="IBTC Guard")

    if cfg.tls_required:
        from ibtc_common.tls import TLS_ONLY_PREFIXES

        @app.middleware("http")
        async def require_tls(request: Request, call_next):
            if request.url.path.startswith(TLS_ONLY_PREFIXES) and request.url.scheme != "https":
                return JSONResponse({"ok": False, "status": "denied",
                                     "reason": "tls_required"}, 403)
            return await call_next(request)
    app.state.guard = st
    app.state.engine = engine
    app.state.cfg = cfg
    app.state.audit = audit

    def now() -> int:
        return int(cfg.clock())

    def log(event: dict) -> None:
        rec = audit.append(event, now())
        reg.on_event(event, rec["ts"])     # pairwise logs mirror their own events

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
            elif r.status == "pending_human" and t > r.m["exp"]:
                r.status, r.reason = "expired", "expired"
            elif r.status in ("signed", "denied", "expired") and t - r.created > 3600:
                del st.requests[rid]

    def freeze(reason: str) -> None:
        st.frozen, st.frozen_reason = True, reason
        log({"t": "freeze", "reason": reason})

    def identity_status() -> str:
        if st.revoked:
            return "revoked"
        if st.valid_until is not None and now() >= st.valid_until:
            return "expired"
        return "active"

    def blocked() -> str | None:
        """Signer-side lifecycle state: if set, G co-signs nothing (no verifier involved)."""
        if st.revoked:
            return "revoked"
        if identity_status() == "expired":
            return "expired_identity"   # lapses on its own unless the user renews
        if st.ceremony and st.ceremony["op"] == "rotate_agent":
            return FROZEN          # A is being replaced: nothing signs until it is done
        if st.frozen:
            return FROZEN
        return None

    def apply_pending_device() -> None:
        pd = st.pending_device
        if pd and now() >= pd["activate_at"]:
            st.ku_pub = bytes.fromhex(pd["pubkey"])
            st.pending_device = None
            st.consecutive_rejects = 0
            log({"t": "device_rotated", "pubkey": pd["pubkey"]})

    def verify_user_cmd(body: dict, ops: tuple[str, ...], allow_r: bool = False):
        """Check a user command {cmd:{op,ts,nonce,...}, sig | r_proof}. Returns (cmd, who)
        or (None, JSONResponse). Caller holds st.lock."""
        cmd = body.get("cmd")
        if not isinstance(cmd, dict) or cmd.get("op") not in ops \
                or not isinstance(cmd.get("ts"), int) or not isinstance(cmd.get("nonce"), str):
            return None, JSONResponse({"ok": False, "reason": "bad_command"}, 400)
        apply_pending_device()
        if abs(cmd["ts"] - now()) > 300 or cmd["nonce"] in st.used_cmd_nonces:
            return None, JSONResponse({"ok": False, "reason": "stale_or_replayed"}, 403)
        try:
            digest = hashlib.sha256(jcs(cmd)).digest()
        except CanonError:
            return None, JSONResponse({"ok": False, "reason": "bad_command"}, 400)
        who = None
        if st.ku_pub is not None and verify_ku(st.ku_pub, digest, body.get("sig")):
            who = "user"
        elif allow_r and verify_ku(st.shares.get("R", b"\0" * 32),
                                   role_proof_message(cmd["op"], digest), body.get("r_proof"),
                                   raw=True):
            who = "R"
        if who is None:
            return None, JSONResponse({"ok": False, "reason": "bad_device_sig"}, 403)
        st.used_cmd_nonces.add(cmd["nonce"])
        return cmd, who

    async def agent_body(request: Request) -> tuple[bytes, JSONResponse | None]:
        """Share-bound channel authentication of A (proof of possession of s_A)."""
        raw = await request.body()
        if cfg.require_agent_auth and not chan.verify(
                request.headers.get(AUTH_HEADER), request.method, request.url.path, raw,
                st.shares, "A"):
            return raw, JSONResponse({"status": "denied", "reason": "agent_auth_failed"}, 401)
        return raw, None

    def tweak_fields(r: SignRequest) -> dict:
        if r.tweak is None:
            return {}
        return {"tweak_hex": r.tweak[0].hex(), "tweak_slope_hex": r.tweak[1].hex()}

    def g_round1(r: SignRequest) -> None:
        r.sid_g, r.commitments_g = sc.round1()
        r.round1_at = cfg.clock()

    # ------------------------------------------------------------ identity

    cp_sigs: dict[tuple, str] = {}

    def signed_checkpoint() -> dict:
        """Merkle root only (reveals nothing), signed with s_G so G cannot deny it."""
        with st.lock:
            cp = audit.checkpoint()
            key = (cp["size"], cp["root"], st.shares.get("G"))
            if key not in cp_sigs:
                cp_sigs.clear()
                sig = sc.prove(checkpoint_message(cfg.did, cp["size"], cp["root"]))
                cp_sigs[key] = base64.b64encode(sig).decode()
            return {**cp, "sig": cp_sigs[key]}

    @app.get("/.well-known/did.json")
    def did_json():
        doc = did_document(cfg.did, y, status=identity_status(), valid_until=st.valid_until)
        doc["ibtc"]["checkpoint"] = signed_checkpoint()
        doc["ibtc"]["shares"] = publish_shares(st.shares)   # public; bind to Y (checkpoint.py)
        return doc

    # ------------------------------------------------------------ transparency

    @app.get("/v1/transparency/checkpoint")
    def checkpoint():
        return signed_checkpoint()

    @app.get("/v1/transparency/consistency")
    def consistency(first: int, second: int):
        """RFC 6962 consistency proof between two published tree sizes (?first=&second=)."""
        with st.lock:
            if not 0 <= first <= second <= len(audit.entries):
                raise HTTPException(400, "bad_range")
            return audit.consistency(first, second)

    @app.get("/v1/receipts/{msg_h}")
    def receipt(msg_h: str):
        """Proof that the user's guard logged co-signing this message. Public: it reveals
        only msg_h (which the asker already knows) and a request id."""
        with st.lock:
            # Pairwise signatures get receipts only from their own log: answering here
            # would confirm the pseudonym belongs to this root identity.
            idx = audit.find(lambda e: e.get("t") == "signed" and e.get("msg_h") == msg_h
                             and "pid" not in e)
            if not idx:
                raise HTTPException(404, "no_receipt")
            return {"entry": audit.entries[idx[-1]], "inclusion": audit.inclusion(idx[-1])}

    @app.post("/v1/disputes")
    async def dispute_http(request: Request):
        body = await strict_json(request)
        return await run_in_threadpool(dispute, body if isinstance(body, dict) else {})

    def dispute(body: dict):
        """Selective disclosure for an arbiter, authorised by the user's device: the
        records for ONE signature (and its intent), each with an inclusion proof."""
        with st.lock:
            cmd, e = verify_user_cmd(body, ("dispute",))
            if cmd is None:
                return e
            from .transparency import dispute_bundle
            if dispute_bundle(audit, cmd.get("msg_h", "")) is None:
                return JSONResponse({"ok": False, "reason": "no_such_signature"}, 404)
            # Log the disclosure first, so the bundle's checkpoint is the one now published.
            log({"t": "disclosed", "msg_h": cmd["msg_h"]})
            return {"ok": True, "bundle": dispute_bundle(audit, cmd["msg_h"])}

    @app.get("/v1/status")
    def status():
        return {"frozen": st.frozen, "frozen_reason": st.frozen_reason,
                "revoked": st.revoked, "identity": identity_status(),
                "valid_until": st.valid_until, "ceremony": (st.ceremony or {}).get("op"),
                "pending_device": bool(st.pending_device),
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
                # Issuance: the identity is bound to this device for a limited period.
                st.ku_pub, st.valid_until = pk, now() + validity
                log({"t": "device", "pubkey": pk.hex(), "valid_until": st.valid_until})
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
            apply_pending_device()
            try:
                it = parse_intent(env, st.ku_pub)
            except IntentError as e:
                return JSONResponse({"reason": str(e)}, status_code=403)
            if it.intent_id in st.intents:
                return JSONResponse({"reason": "duplicate_intent"}, status_code=403)
            st.intents[it.intent_id] = it
            # The user's own signature goes into the log, so an arbiter can later verify
            # the envelope came from K_U without trusting G.
            log({"t": "intent", "intent_id": it.intent_id, "allowed": it.allowed,
                 "window": {"nbf": it.nbf, "exp": it.exp}, "user_sig": env["user_sig"]})
        return {"intent_id": it.intent_id}

    # ------------------------------------------------------------ signing

    @app.post("/v1/sign-requests")
    async def sign_request_http(request: Request):
        raw, denied = await agent_body(request)
        if denied:
            return denied
        try:
            body = parse(raw)
        except CanonError:
            body = None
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
            b = blocked()
            if b:
                log({"t": "deny", "msg_h": hashlib.sha256(msg).hexdigest(), "reason": b})
                return JSONResponse({"status": "denied", "reason": b}, 403)
            msg_h = hashlib.sha256(msg).hexdigest()
            # Which identity signs: Y, or the pairwise Y_c bound to exactly this verifier.
            # Proof invariant C1 (paper, Thm. multi-identity): the identity is fixed here,
            # before G's round-1 commitment exists. Do not let round 1 precede this choice.
            p = reg.by_kid.get(m.get("key_id")) if isinstance(m.get("key_id"), str) else None
            why = None
            if p is not None and p.revoked:
                why = "revoked"
            elif p is not None and m.get("verifier_id") != p.counterparty:
                why = "pseudonym_mismatch"      # one counterparty's identity used with another
            elif p is None and pairwise and m.get("key_id") == kid:
                why = "pairwise_required"       # the root identity would link counterparties
            if why:
                log({"t": "deny", "msg_h": msg_h, "reason": why})
                return JSONResponse({"status": "denied", "reason": why}, 403)
            d = engine.evaluate(m, st.intents, now(), False, key_id=p.kid if p else kid)
            rid = secrets.token_urlsafe(16)
            r = SignRequest(rid, m, msg, status="denied", reason=d.reason,
                            reservation=d.reservation, created=cfg.clock(), pseudonym=p,
                            tweak=p.tweak if p else None)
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
                return {"status": "approved", "request_id": rid, "commitments": r.commitments_g,
                        **tweak_fields(r)}
            assert d.kind == HUMAN
            pending = sum(1 for x in st.requests.values() if x.status == "pending_human")
            if pending >= cfg.policy["human"]["max_pending"]:   # Q3: approval bombing
                log({"t": "deny", "msg_h": msg_h, "reason": RATE_LIMITED})
                return JSONResponse({"status": "denied", "reason": RATE_LIMITED}, 403)
            r.status = "pending_human"
            r.tier_human = m.get("tier") == "human"
            st.requests[rid] = r
            log({"t": "pending_human", "rid": rid, "msg_h": msg_h, "reason": d.reason})
            return JSONResponse({
                "status": "needs_human", "request_id": rid, "reason": d.reason,
                "approve_url": f"{cfg.public_base_url}/approve/{rid}",
            }, 202)

    @app.get("/v1/sign-requests/{rid}")
    async def sign_request_status_http(rid: str, request: Request):
        _, denied = await agent_body(request)
        if denied:
            return denied
        return await run_in_threadpool(sign_request_status, rid)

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
                b = blocked()
                if b:
                    return {"status": "denied", "request_id": rid, "reason": b}
                if r.sid_g is None:   # human-approved: round 1 happens now, nonce fresh
                    g_round1(r)
                out["commitments"] = r.commitments_g
                out.update(tweak_fields(r))
            return out

    @app.post("/v1/sign-requests/{rid}/round2")
    async def sign_round2_http(rid: str, request: Request):
        raw, denied = await agent_body(request)
        if denied:
            return denied
        try:
            body = parse(raw)
        except CanonError:
            body = None
        return await run_in_threadpool(sign_round2, rid, body if isinstance(body, dict) else {})

    def sign_round2(rid: str, body: dict):
        with st.lock:
            expire_stale()
            r = st.requests.get(rid)
            if r is None:
                raise HTTPException(404, "unknown_request")
            b = blocked()
            if b:
                return JSONResponse({"status": "denied", "reason": b}, 403)
            if r.status != "approved" or r.sid_g is None:
                if r.tier_human and r.status == "pending_human":
                    log({"t": "alert", "rid": rid, "reason": TIER_FORGED})
                    return JSONResponse({"status": "denied", "reason": TIER_FORGED}, 403)
                return JSONResponse({"status": "denied",
                                     "reason": r.reason or "not_approved"}, 403)
            sid, r.sid_g = r.sid_g, None        # one round-2 attempt per G session
            try:
                share = sc.round2(sid, body.get("signing_package"), r.msg,
                                  tweak=r.tweak)
            except SidecarError as e:
                reason = MESSAGE_MISMATCH if e.code in (
                    "message_mismatch", "commitment_mismatch", "bad_signing_package") else e.code
                release(r, "denied", reason)
                log({"t": "alert", "rid": rid, "reason": reason})
                return JSONResponse({"status": "denied", "reason": reason}, 403)
            # Conservative: counted as spent once G releases its share (R6).
            r.status = "signed"
            r.reservation = None
            log({"t": "signed", "rid": rid, "msg_h": hashlib.sha256(r.msg).hexdigest(),
                 **({"pid": r.pseudonym.label} if r.pseudonym else {})})
            return {"signature_share": share}

    # ------------------------------------------------------------ P1: intent drafts

    @app.post("/v1/intent-drafts")
    async def create_draft_http(request: Request):
        env = await strict_json(request)
        if not isinstance(env, dict) or "user_sig" in env:
            return JSONResponse({"reason": "bad_envelope"}, status_code=403)
        did_ = secrets.token_urlsafe(12)
        with st.lock:
            st.drafts[did_] = env
        return {"draft_id": did_, "review_url": f"{cfg.public_base_url}/intents/review/{did_}"}

    @app.get("/v1/intent-drafts/{draft_id}")
    def get_draft(draft_id: str):
        env = st.drafts.get(draft_id)
        if env is None:
            raise HTTPException(404, "unknown_draft")
        return {"envelope": env, "digest_hex": envelope_digest(env).hex()}

    @app.get("/intents/review/{draft_id}", response_class=HTMLResponse)
    def review_draft(draft_id: str):
        env = st.drafts.get(draft_id)
        if env is None:
            raise HTTPException(404, "unknown_draft")
        try:
            page = render.intent_page(draft_id, env, envelope_digest(env).hex())
        except (KeyError, TypeError, CanonError) as e:
            raise HTTPException(400, "bad_envelope") from e
        return HTMLResponse(page, headers={"Content-Security-Policy": render.CSP})

    # ------------------------------------------------------------ P3: human approval

    def approval_view(rid: str) -> tuple[SignRequest, dict]:
        r = st.requests.get(rid)
        if r is None:
            raise HTTPException(404, "unknown_request")
        f = render.fields(r.m, cfg.payees)
        if r.reason == "budget_exceeded":
            f["warnings"].append("exceeds the budget / count you set for this task")
        elif r.reason == "no_intent":
            f["warnings"].append("you have not authorised any task this could belong to")
        return r, f

    @app.get("/approve/{rid}", response_class=HTMLResponse)
    def approve_page(rid: str):
        with st.lock:
            expire_stale()
            r, f = approval_view(rid)
            page = render.approval_page(rid, r.m, f, approval_digest(r.m).hex(), r.reason,
                                        r.status)
        return HTMLResponse(page, headers={"Content-Security-Policy": render.CSP,
                                           "X-Frame-Options": "DENY"})

    @app.get("/v1/approvals/{rid}")
    def approval_json(rid: str):
        """Machine-readable twin of the approval page, fetched by the user device."""
        with st.lock:
            expire_stale()
            r, f = approval_view(rid)
            return {"request_id": rid, "status": r.status, "reason": r.reason, "m": r.m,
                    "fields": f, "digest_hex": approval_digest(r.m).hex()}

    @app.post("/approve/{rid}/sign")
    async def approve_sign_http(rid: str, request: Request):
        body = await strict_json(request)
        return await run_in_threadpool(approve_sign, rid, body if isinstance(body, dict) else {})

    def approve_sign(rid: str, body: dict):
        decision, sig = body.get("decision"), body.get("sig")
        with st.lock:
            expire_stale()
            apply_pending_device()
            r = st.requests.get(rid)
            if r is None:
                raise HTTPException(404, "unknown_request")
            b = blocked()
            if b:
                return JSONResponse({"ok": False, "reason": b}, 403)
            if st.ku_pub is None or not isinstance(sig, str):
                return JSONResponse({"ok": False, "reason": "bad_device_sig"}, 403)
            if sig in st.used_device_sigs:                   # constraint 5 / Q6
                log({"t": "alert", "rid": rid, "reason": "device_sig_replay"})
                return JSONResponse({"ok": False, "reason": "device_sig_replay"}, 403)
            if r.status != "pending_human":
                return JSONResponse({"ok": False, "reason": f"not_pending:{r.status}"}, 409)
            if decision == "approve":
                digest = approval_digest(r.m)
            elif decision == "reject":
                digest = reject_digest(rid)
            else:
                return JSONResponse({"ok": False, "reason": "bad_decision"}, 400)
            if not verify_ku(st.ku_pub, digest, sig):
                return JSONResponse({"ok": False, "reason": "bad_device_sig"}, 403)
            st.used_device_sigs.add(sig)
            if decision == "approve":
                r.status, r.reason = "approved", "human_approved"
                st.consecutive_rejects = 0
                log({"t": "human_approved", "rid": rid,
                     "msg_h": hashlib.sha256(r.msg).hexdigest(), "device_sig": sig})
                return {"ok": True, "status": "approved"}
            r.status, r.reason = "denied", "user_rejected"
            st.consecutive_rejects += 1
            log({"t": "human_rejected", "rid": rid})
            if st.consecutive_rejects >= cfg.policy["human"]["freeze_after_rejects"]:
                freeze("approval_bombing")
                for x in st.requests.values():
                    if x.status == "pending_human":
                        x.status, x.reason = "denied", FROZEN
            return {"ok": True, "status": "denied", "frozen": st.frozen}

    # ------------------------------------------------------------ P6: freeze

    @app.post("/v1/freeze")
    async def freeze_http(request: Request):
        body = await strict_json(request)
        return await run_in_threadpool(freeze_cmd, body if isinstance(body, dict) else {})

    def freeze_cmd(body: dict):
        with st.lock:
            cmd, err = verify_user_cmd(body, ("freeze", "unfreeze"))
            if cmd is None:
                return err
            if cmd["op"] == "freeze":
                freeze("user")
            else:
                st.frozen, st.frozen_reason, st.consecutive_rejects = False, None, 0
                log({"t": "unfreeze"})
            return {"ok": True, "frozen": st.frozen}

    from .lifecycle import register as register_lifecycle
    register_lifecycle(app, SimpleNamespace(
        st=st, sc=sc, cfg=cfg, log=log, now=now, verify_user_cmd=verify_user_cmd,
        apply_pending_device=apply_pending_device, validity=validity, reg=reg))
    from .pairwise import register as register_pairwise
    register_pairwise(app, SimpleNamespace(
        st=st, sc=sc, cfg=cfg, reg=reg, pairwise=pairwise, log=log, audit=audit,
        blocked=blocked, identity_status=identity_status, agent_body=agent_body,
        verify_user_cmd=verify_user_cmd))
    app.state.pseudonyms = reg
    return app


def reject_digest(rid: str) -> bytes:
    """What the device signs to reject a pending request."""
    return hashlib.sha256(jcs({"decision": "reject", "request_id": rid})).digest()


def verify_ku(pub: bytes, digest: bytes, sig_b64: Any, raw: bool = False) -> bool:
    """Ed25519 check of a base64 signature (over `digest`; `raw` only documents that the
    message is a full role-proof transcript rather than a 32-byte digest)."""
    try:
        VerifyKey(pub).verify(digest, base64.b64decode(sig_b64, validate=True))
        return True
    except (BadSignatureError, ValueError, TypeError):
        return False


def _replay(st: GuardState, events: list[dict]) -> None:
    """Rebuild device key, intents and budget counters from the verified audit chain."""
    open_res: dict[str, tuple] = {}
    for ev in events:
        t = ev.get("t")
        if t == "device":
            st.ku_pub = bytes.fromhex(ev["pubkey"])
            st.valid_until = ev.get("valid_until")
        elif t == "renewed":
            st.valid_until = ev["valid_until"]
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
        elif t == "unfreeze":
            st.frozen, st.frozen_reason = False, None
        elif t == "device_recovery_pending":
            st.pending_device = {"pubkey": ev["pubkey"], "activate_at": ev["activate_at"]}
        elif t == "device_recovery_cancelled":
            st.pending_device = None
        elif t == "device_rotated":
            st.ku_pub, st.pending_device = bytes.fromhex(ev["pubkey"]), None
        elif t == "revoked":
            st.revoked, st.revoked_reason = True, ev.get("reason")
    # Reservations open at shutdown stay counted (conservative, R6): G's nonces died with
    # the process so they can never complete, but over-counting only means asking the user.
