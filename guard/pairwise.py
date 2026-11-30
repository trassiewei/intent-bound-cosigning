"""G side of pairwise identities (see ibtc_common/pairwise.py for the construction).

G keeps one registry entry per counterparty: the secret line g_c(z) = t_c + a_c·z, the
derived key Y_c = Y + t_c·B and a *separate* transparency log. Separate logs matter: a shared Merkle root, a shared entry
chain (`prev` hashes) or shared sequence numbers would let two counterparties link their
customers by comparing what they were shown. Each pairwise log is a pure function of the
main log (rebuilt on replay), and its checkpoint is signed with G's derived share
s_G + g_c(2), verifiable under V_G + g_c(2)·B, which the pairwise DID document publishes along
with the other derived verifying shares, so `checkpoint.verified_checkpoint` applies as is.

Nothing else may be shared either: no common offset on the verifying shares (pairwise.py)
and no root expiry timestamp. The main (root) log records each registration with (t_c, a_c). It is never published, only
committed to by the root checkpoint, so the link Y_c <-> Y is disclosed only by the user's
device (`/v1/pseudonyms/link`) or inside a dispute bundle.

Routes
  POST /v1/sign-requests/identity          A: which identity signs for this verifier
  GET  /p/{label}/did.json                 pairwise did:web document
  GET  /p/{label}/v1/transparency/...      checkpoint, consistency proofs
  GET  /p/{label}/v1/receipts/{msg_h}      receipts (pairwise log only)
  POST /v1/pseudonyms/link                 K_U: disclose the link proof for one pseudonym
  POST /v1/pseudonyms/revoke               K_U: retire one pseudonym; the rest keep working
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from ibtc_common.checkpoint import checkpoint_message, publish_shares
from ibtc_common.didweb import did_document
from ibtc_common.jcs import CanonError, parse
from ibtc_common.messages import key_id
from ibtc_common.pairwise import (
    derive_shares,
    label_of,
    link_statement,
    new_tweak,
    pairwise_did,
    shift,
)
from ibtc_common.schema import SchemaError
from ibtc_common.schema import did as check_did

from .audit import AuditLog


@dataclass
class Pseudonym:
    counterparty: str
    t: bytes            # g(0): Y_c = Y + t·B (disclosed in a link proof)
    a: bytes            # slope of g: never disclosed; makes published shares unlinkable
    y: bytes
    did: str
    revoked: bool = False
    log: AuditLog = field(default_factory=AuditLog)    # in memory, rebuilt from main log

    @property
    def label(self) -> str:
        return label_of(self.y)

    @property
    def kid(self) -> str:
        return key_id(self.y)

    @property
    def tweak(self) -> tuple[bytes, bytes]:
        return self.t, self.a


class Registry:
    def __init__(self, root_did: str, y: bytes):
        self.root_did, self.y = root_did, y
        self.by_label: dict[str, Pseudonym] = {}
        self.by_cp: dict[str, Pseudonym] = {}
        self.by_kid: dict[str, Pseudonym] = {}

    def _add(self, counterparty: str, t: bytes, a: bytes) -> Pseudonym:
        y_c = shift(self.y, t)
        p = Pseudonym(counterparty, t, a, y_c, pairwise_did(self.root_did, y_c))
        self.by_label[p.label] = self.by_cp[counterparty] = self.by_kid[p.kid] = p
        return p

    def create(self, counterparty: str) -> tuple[Pseudonym, dict]:
        """New pseudonym and the main-log event that records it."""
        p = self._add(counterparty, new_tweak(), new_tweak())
        return p, {"t": "pseudonym", "pid": p.label, "counterparty": counterparty,
                   "y": p.y.hex(), "tweak": p.t.hex(), "slope": p.a.hex()}

    def reslope(self) -> dict:
        """Main-log event giving every identity a fresh slope. Run after each share refresh:
        otherwise every pairwise verifying share would move by the same a_r·i·B, and two
        merchants comparing a document before and after the refresh could link them."""
        return {"t": "pseudonyms_resloped",
                "slopes": {pid: new_tweak().hex() for pid in self.by_label}}

    def on_event(self, ev: dict, ts: int) -> None:
        """Mirror a main-log event into the pairwise registry / logs (live and replay)."""
        t = ev.get("t")
        if t == "pseudonym" and ev["pid"] not in self.by_label:
            self._add(ev["counterparty"], bytes.fromhex(ev["tweak"]), bytes.fromhex(ev["slope"]))
        elif t == "signed" and ev.get("pid") in self.by_label:
            self.by_label[ev["pid"]].log.append({"t": "signed", "msg_h": ev["msg_h"]}, ts)
        elif t == "pseudonyms_resloped":
            for pid, a in ev["slopes"].items():
                if pid in self.by_label:
                    self.by_label[pid].a = bytes.fromhex(a)
        elif t == "pseudonym_revoked" and ev.get("pid") in self.by_label:
            p = self.by_label[ev["pid"]]
            if not p.revoked:
                p.revoked = True
                p.log.append({"t": "revoked"}, ts)

    def replay(self, entries: list[dict]) -> None:
        for e in entries:
            self.on_event(e["event"], e["ts"])


def register(app: FastAPI, ctx: Any) -> None:
    st, sc, cfg, reg = ctx.st, ctx.sc, ctx.cfg, ctx.reg
    cp_sigs: dict[tuple, str] = {}

    def lookup(label: str) -> Pseudonym:
        p = reg.by_label.get(label)
        if p is None:
            raise HTTPException(404, "unknown_identity")
        return p

    def status_of(p: Pseudonym) -> str:
        root = ctx.identity_status()
        return "revoked" if root == "active" and p.revoked else root

    def signed_checkpoint(p: Pseudonym) -> dict:
        with st.lock:
            cp = p.log.checkpoint()
            k = (p.label, cp["size"], cp["root"], st.shares.get("G"))
            if k not in cp_sigs:
                sig = sc.prove(checkpoint_message(p.did, cp["size"], cp["root"]), tweak=p.tweak)
                cp_sigs[k] = base64.b64encode(sig).decode()
            return {**cp, "sig": cp_sigs[k]}

    async def body_of(request: Request) -> dict:
        try:
            b = parse(await request.body())
        except CanonError:
            b = None
        return b if isinstance(b, dict) else {}

    # ------------------------------------------------------------ A: pick the identity

    @app.post("/v1/sign-requests/identity")
    async def identity_http(request: Request):
        raw, denied = await ctx.agent_body(request)
        if denied:
            return denied
        try:
            body = parse(raw)
        except CanonError:
            body = None
        return await run_in_threadpool(identity, body if isinstance(body, dict) else {})

    def identity(body: dict):
        """The identity that signs toward `verifier_id`. In pairwise mode this is decided
        by G from the verifier alone, so neither A nor the LLM can choose to reuse one
        counterparty's identity with another (G also enforces it on every request)."""
        vid = body.get("verifier_id")
        try:
            check_did(vid, "verifier_id")
        except SchemaError:
            return JSONResponse({"status": "denied", "reason": "schema_unknown"}, 403)
        with st.lock:
            b = ctx.blocked()
            if b:
                return JSONResponse({"status": "denied", "reason": b}, 403)
            if not ctx.pairwise:
                return {"mode": "root", "did": cfg.did, "key_id": key_id(reg.y)}
            p = reg.by_cp.get(vid)
            if p is None:
                p, ev = reg.create(vid)
                ctx.log(ev)
            if p.revoked:
                return JSONResponse({"status": "denied", "reason": "revoked"}, 403)
            # t_c goes to A (over mTLS): A needs it for its derived share. It reveals the
            # link Y_c <-> Y, which A (holder of s_A) is entitled to know anyway.
            return {"mode": "pairwise", "did": p.did, "key_id": p.kid, "tweak_hex": p.t.hex(),
                    "tweak_slope_hex": p.a.hex()}

    # ------------------------------------------------------------ public, per pseudonym

    @app.get("/p/{label}/did.json")
    def did_json(label: str):
        p = lookup(label)
        with st.lock:
            # No valid_until here: the root's exact expiry time would be the same in every
            # pairwise document and link them. G still enforces expiry for all identities.
            doc = did_document(p.did, p.y, status=status_of(p))
            doc["ibtc"]["checkpoint"] = signed_checkpoint(p)
            doc["ibtc"]["shares"] = publish_shares(derive_shares(st.shares, p.t, p.a))
        return doc

    @app.get("/p/{label}/v1/transparency/checkpoint")
    def checkpoint(label: str):
        return signed_checkpoint(lookup(label))

    @app.get("/p/{label}/v1/transparency/consistency")
    def consistency(label: str, first: int, second: int):
        p = lookup(label)
        with st.lock:
            if not 0 <= first <= second <= len(p.log.entries):
                raise HTTPException(400, "bad_range")
            return p.log.consistency(first, second)

    @app.get("/p/{label}/v1/receipts/{msg_h}")
    def receipt(label: str, msg_h: str):
        p = lookup(label)
        with st.lock:
            idx = p.log.find(lambda e: e.get("t") == "signed" and e.get("msg_h") == msg_h)
            if not idx:
                raise HTTPException(404, "no_receipt")
            return {"entry": p.log.entries[idx[-1]], "inclusion": p.log.inclusion(idx[-1])}

    # ------------------------------------------------------------ user device

    def by_cmd(cmd: dict) -> Pseudonym | None:
        return reg.by_label.get(cmd.get("pid", "")) or reg.by_cp.get(cmd.get("counterparty", ""))

    @app.post("/v1/pseudonyms/link")
    async def link_http(request: Request):
        return await run_in_threadpool(link, await body_of(request))

    def link(body: dict):
        """Selective linkage: the proof that ONE pseudonym belongs to Y, plus the main-log
        record of its registration with an inclusion proof against the root checkpoint."""
        with st.lock:
            cmd, e = ctx.verify_user_cmd(body, ("link",))
            if cmd is None:
                return e
            p = by_cmd(cmd)
            if p is None:
                return JSONResponse({"ok": False, "reason": "unknown_identity"}, 404)
            ctx.log({"t": "linked", "pid": p.label})
            i = ctx.audit.find(lambda ev: ev.get("t") == "pseudonym" and ev.get("pid") == p.label)[0]
            return {"ok": True, "link": link_statement(cfg.did, reg.y, p.y, p.t),
                    "record": {"entry": ctx.audit.entries[i], "inclusion": ctx.audit.inclusion(i)}}

    @app.post("/v1/pseudonyms/revoke")
    async def revoke_http(request: Request):
        return await run_in_threadpool(revoke, await body_of(request))

    def revoke(body: dict):
        with st.lock:
            cmd, e = ctx.verify_user_cmd(body, ("pseudonym_revoke",))
            if cmd is None:
                return e
            p = by_cmd(cmd)
            if p is None:
                return JSONResponse({"ok": False, "reason": "unknown_identity"}, 404)
            if not p.revoked:
                ctx.log({"t": "pseudonym_revoked", "pid": p.label})
            return {"ok": True, "did": p.did, "status": status_of(p)}
