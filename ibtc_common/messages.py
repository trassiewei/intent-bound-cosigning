"""Signed Message assembly and key identifiers."""
from __future__ import annotations

import base64
import hashlib
import secrets
from typing import Any

from .jcs import jcs, nfc


def key_id(y: bytes) -> str:
    """key_id = H(Y): hex SHA-256 of the 32-byte group verifying key."""
    return hashlib.sha256(y).hexdigest()


def new_nonce() -> str:
    return secrets.token_hex(16)  # 128 bits


def build_message(action: dict, verifier_id: str, kid: str, *, iat: int, ttl: int = 300,
                  nonce: str | None = None, tier: str | None = None) -> dict:
    m: dict[str, Any] = {
        "v": 1,
        "key_id": kid,
        "verifier_id": verifier_id,
        "nonce": nonce or new_nonce(),
        "iat": iat,
        "exp": iat + ttl,
        "action": nfc(action),
    }
    if tier is not None:
        m["tier"] = tier
    return m


def unsigned(m: dict) -> dict:
    return {k: v for k, v in m.items() if k != "sig"}


def signing_bytes(m: dict) -> bytes:
    """The exact bytes FROST signs: JCS(all fields except sig).

    Proof invariant C2: these always start with '{' (a JCS object), so they can never equal
    the 0x00-prefixed strings the multi-identity reduction uses."""
    return jcs(unsigned(m))


def attach_sig(m: dict, sig: bytes) -> dict:
    out = dict(m)
    out["sig"] = base64.b64encode(sig).decode()
    return out


def approval_digest(m: dict) -> bytes:
    """What the user device signs for tier=human: SHA-256(JCS(m))."""
    return hashlib.sha256(signing_bytes(m)).digest()
