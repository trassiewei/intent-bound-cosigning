"""A — the agent signer. Holds no key material itself; s_A lives in its sidecar.

The only operation exposed to the LLM is POST /v1/request_action.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx
from fastapi import FastAPI
from fastapi.responses import JSONResponse

from ibtc_common.chanauth import ShareAuth
from ibtc_common.jcs import CanonError
from ibtc_common.messages import attach_sig, build_message, key_id, signing_bytes
from ibtc_common.sidecar import SidecarClient, SidecarError
from ibtc_common.tls import client as tls_client


@dataclass
class AgentConfig:
    sidecar_url: str = "http://127.0.0.1:8201"
    guard_url: str = "http://127.0.0.1:8100"
    tls_dir: str | None = None           # mutual TLS to G when guard_url is https
    clock: Callable[[], float] = time.time


def _tweak_of(body: dict) -> dict:
    """The pairwise (t, a) G uses for this very request (slopes change on refresh)."""
    return {k: body[k] for k in ("tweak_hex", "tweak_slope_hex") if k in body}


class AgentSigner:
    """Coordinator logic, usable in-process (eval scripts) or behind the HTTP app."""

    def __init__(self, cfg: AgentConfig, sidecar: SidecarClient | None = None,
                 guard: httpx.Client | None = None):
        self.cfg = cfg
        self.sc = sidecar or SidecarClient(cfg.sidecar_url)
        self.guard = guard or tls_client(cfg.guard_url, cfg.tls_dir, "agent")
        self.kid = key_id(self.sc.pubkey())
        # A authenticates to G with its FROST share (no separate channel credential).
        self.auth = ShareAuth("A", self.sc, cfg.clock)
        self.pending: dict[str, dict] = {}   # request_id -> m awaiting human approval
        self.identities: dict[str, dict] = {}   # verifier_id -> identity G assigned

    def identity(self, verifier_id: str) -> dict:
        """The identity (root Y, or the pairwise Y_c) G assigns to this verifier."""
        if verifier_id not in self.identities:
            r = self.guard.post("/v1/sign-requests/identity", json={"verifier_id": verifier_id},
                                auth=self.auth)
            if r.status_code != 200:
                return {"error": r.json().get("reason", f"http_{r.status_code}")}
            self.identities[verifier_id] = r.json()
        return self.identities[verifier_id]

    @staticmethod
    def _tweak(ident: dict) -> tuple[bytes, bytes] | None:
        if not ident.get("tweak_hex"):
            return None
        return bytes.fromhex(ident["tweak_hex"]), bytes.fromhex(ident["tweak_slope_hex"])

    def request_action(self, action: Any, verifier_id: str, tier: str | None = None) -> dict:
        ident = self.identity(verifier_id) if isinstance(verifier_id, str) else {}
        if "error" in ident:
            return {"status": "denied", "reason": ident["error"]}
        try:
            m = build_message(action, verifier_id, ident.get("key_id", self.kid),
                              iat=int(self.cfg.clock()), tier=tier)
            msg = signing_bytes(m)
        except (CanonError, TypeError, AttributeError) as e:
            return {"status": "denied", "reason": "schema_unknown", "detail": str(e)}
        # A's round-1 nonce is generated only after G approves, so denied or pending
        # requests never leave live nonces behind (and cannot exhaust A's sidecar).
        r = self.guard.post("/v1/sign-requests", json={"m": m}, auth=self.auth)
        body = r.json()
        if r.status_code == 202:
            self.pending[body["request_id"]] = m
            return {"status": "needs_human", "approve_url": body["approve_url"],
                    "request_id": body["request_id"], "reason": body.get("reason")}
        if r.status_code != 200:
            return {"status": "denied", "reason": body.get("reason", f"http_{r.status_code}")}
        sid_a, comm_a = self.sc.round1()
        return self._finish(body["request_id"], m, msg, sid_a, comm_a, body["commitments"],
                            {**ident, **_tweak_of(body)})

    def complete(self, request_id: str) -> dict:
        """Continue a human-approved request (poll result of GET /v1/sign-requests/{id})."""
        m = self.pending.get(request_id)
        ident = self.identities.get(m["verifier_id"], {}) if m else {}
        if m is None:
            return {"status": "denied", "reason": "unknown_request"}
        r = self.guard.get(f"/v1/sign-requests/{request_id}", auth=self.auth)
        body = r.json()
        if r.status_code != 200 or body.get("status") != "approved":
            status = body.get("status", "denied")
            if status in ("pending_human",):
                return {"status": "needs_human", "request_id": request_id}
            self.pending.pop(request_id, None)
            return {"status": "denied", "reason": body.get("reason", status)}
        self.pending.pop(request_id, None)
        sid_a, comm_a = self.sc.round1()   # fresh nonce: human latency exceeds nonce TTL
        return self._finish(request_id, m, signing_bytes(m), sid_a, comm_a, body["commitments"],
                            {**ident, **_tweak_of(body)})

    def _finish(self, rid: str, m: dict, msg: bytes, sid_a: str, comm_a: Any,
                comm_g: Any, ident: dict) -> dict:
        tweak = self._tweak(ident)
        try:
            pkg = self.sc.signing_package({"A": comm_a, "G": comm_g}, msg)
        except SidecarError as e:
            return {"status": "denied", "reason": e.code}
        r = self.guard.post(f"/v1/sign-requests/{rid}/round2", json={"signing_package": pkg},
                            auth=self.auth)
        if r.status_code != 200:
            return {"status": "denied", "reason": r.json().get("reason", f"http_{r.status_code}")}
        share_g = r.json()["signature_share"]
        try:
            share_a = self.sc.round2(sid_a, pkg, msg, tweak=tweak)
            sig = self.sc.aggregate(pkg, {"A": share_a, "G": share_g}, tweak=tweak)
        except SidecarError as e:
            return {"status": "denied", "reason": e.code}
        # signer_did: the did:web the verifier resolves this key from (account binding)
        return {"status": "signed", "signed_message": attach_sig(m, sig),
                "signer_did": ident.get("did")}


def create_app(cfg: AgentConfig | None = None, signer: AgentSigner | None = None) -> FastAPI:
    signer = signer or AgentSigner(cfg or AgentConfig())
    app = FastAPI(title="IBTC Agent Signer")
    app.state.signer = signer

    @app.post("/v1/request_action")
    def request_action(body: dict):
        out = signer.request_action(body.get("action"), body.get("verifier_id"))
        code = {"signed": 200, "needs_human": 202}.get(out["status"], 403)
        return JSONResponse(out, status_code=code)

    @app.get("/v1/request_action/{request_id}")
    def request_action_status(request_id: str):
        """Poll a needs_human request; completes the co-signature once the user approved."""
        out = signer.complete(request_id)
        code = {"signed": 200, "needs_human": 202}.get(out["status"], 403)
        return JSONResponse(out, status_code=code)

    return app
