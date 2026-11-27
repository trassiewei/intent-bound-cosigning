"""User-device flows. The device talks to G directly (never via A) and signs only what
it fetched from G and showed the user."""
from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from functools import cache
from pathlib import Path
from urllib.parse import urlparse

import httpx
import yaml

from guard import render
from guard.app import reject_digest
from guard.policy import envelope_digest
from ibtc_common.messages import approval_digest

from .device import UserDevice

Decide = Callable[[dict], bool]
DISPLAY_KEYS = ("action_type", "counterparty_id", "counterparty_name", "amount",
                "verifier_id", "expires", "tier")


@cache
def default_directory() -> dict:
    """The device's own copy of the public counterparty directory."""
    return yaml.safe_load((Path(__file__).resolve().parent.parent / "config/payees.yaml")
                          .read_text())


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
                    decide: Decide, directory: dict | None = None) -> dict:
    """P3.2: fetch m from G, show G's structured fields, sign approve/reject."""
    rid = _rid(approve_url)
    r = guard.get(f"/v1/approvals/{rid}")
    r.raise_for_status()
    body = r.json()
    m = body["m"]
    # The device signs only what it can check: recompute the digest and render the
    # fields itself from m (trusted rendering on the device, not on any server).
    if approval_digest(m).hex() != body["digest_hex"]:
        return {"ok": False, "reason": "digest_mismatch"}
    local = render.fields(m, directory if directory is not None else default_directory())
    for w in body["fields"].get("warnings", []):     # G may know more (budget state)
        if w not in local["warnings"]:
            local["warnings"].append(w)
    mismatch = [k for k in DISPLAY_KEYS if body["fields"].get(k) != local.get(k)]
    if mismatch:
        local["warnings"].append(f"guard display disagrees with the signed bytes: {mismatch}")
    if decide(local) and not mismatch:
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
