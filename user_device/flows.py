"""User-device flows. The device talks to G directly (never via A) and signs only what
it fetched from G and showed the user."""
from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from urllib.parse import urlparse

import httpx

from guard.app import reject_digest
from guard.policy import envelope_digest
from ibtc_common.messages import approval_digest

from .device import UserDevice

Decide = Callable[[dict], bool]


def _rid(url_or_id: str) -> str:
    return urlparse(url_or_id).path.rstrip("/").rsplit("/", 1)[-1] if "/" in url_or_id \
        else url_or_id


def confirm_intent(guard: httpx.Client, dev: UserDevice, draft: str, decide: Decide) -> dict:
    """P1.2-3: fetch the draft from G, show it, sign with K_U, submit."""
    r = guard.get(f"/v1/intent-drafts/{_rid(draft)}")
    r.raise_for_status()
    body = r.json()
    env = body["envelope"]
    if envelope_digest(env).hex() != body["digest_hex"]:
        return {"ok": False, "reason": "digest_mismatch"}
    if not decide(env):
        return {"ok": False, "reason": "user_declined"}
    r = guard.post("/v1/intents", json=dev.sign_envelope(env))
    return {"ok": r.status_code == 200, **r.json()}


def review_approval(guard: httpx.Client, dev: UserDevice, approve_url: str,
                    decide: Decide) -> dict:
    """P3.2: fetch m from G, show G's structured fields, sign approve/reject."""
    rid = _rid(approve_url)
    r = guard.get(f"/v1/approvals/{rid}")
    r.raise_for_status()
    body = r.json()
    m = body["m"]
    # Recompute the digest locally: the device signs only what it can check.
    if approval_digest(m).hex() != body["digest_hex"]:
        return {"ok": False, "reason": "digest_mismatch"}
    if decide(body["fields"]):
        payload = {"decision": "approve", "sig": dev.approve(m)}
    else:
        payload = {"decision": "reject", "sig": dev._sign(reject_digest(rid))}
    r = guard.post(f"/approve/{rid}/sign", json=payload)
    return {"http": r.status_code, **r.json()}


def freeze(guard: httpx.Client, dev: UserDevice, op: str = "freeze",
           ts: int | None = None) -> dict:
    cmd = {"op": op, "ts": ts if ts is not None else int(time.time()),
           "nonce": secrets.token_hex(16)}
    r = guard.post("/v1/freeze", json={"cmd": cmd, "sig": dev.sign_command(cmd)})
    return {"http": r.status_code, **r.json()}
