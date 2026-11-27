"""V-side library: standard Ed25519 verification + replay cache + did:web keys.

    v = Verifier("did:web:air.example", trusted_dids=["did:web:localhost%3A8100"])
    v.verify(signed_message, "did:web:air.example", require_tier=None) -> VerifyResult

Y is taken ONLY from the trusted DIDs' did:web documents (SPEC constraint 6);
anything an agent card says about keys is ignored.
"""
from __future__ import annotations

import base64
import binascii
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from ibtc_common.didweb import DidWebResolver, document_status, keys_from_document
from ibtc_common.jcs import CanonError, check
from ibtc_common.messages import signing_bytes
from ibtc_common.schema import SchemaError, validate_message

CLOCK_SKEW = 30
CODES = ("bad_sig", "wrong_verifier", "expired", "replay", "unknown_key",
         "tier_required", "schema_invalid", "revoked")
KEY_TTL = 60   # seconds a resolved DID document is trusted before re-fetching


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    code: str | None = None

    def __bool__(self) -> bool:
        return self.ok


OK = VerifyResult(True)


def _err(code: str) -> VerifyResult:
    return VerifyResult(False, code)


class Verifier:
    def __init__(self, verifier_id: str, trusted_dids: list[str],
                 resolver: DidWebResolver | None = None,
                 clock: Callable[[], float] = time.time, skew: int = CLOCK_SKEW,
                 key_ttl: int = KEY_TTL):
        self.verifier_id = verifier_id
        self.trusted_dids = list(trusted_dids)
        self.resolver = resolver or DidWebResolver()
        self.clock = clock
        self.skew = skew
        self.key_ttl = key_ttl
        self._keys: dict[str, bytes] = {}
        self._revoked: set[str] = set()
        self._fetched_at: float | None = None
        self._replay: dict[tuple[str, str], int] = {}
        self._lock = threading.Lock()

    def refresh_keys(self) -> None:
        keys: dict[str, bytes] = {}
        revoked: set[str] = set(self._revoked)   # revocation is permanent once seen
        for did in self.trusted_dids:
            try:
                doc = self.resolver.resolve(did)
                ks = keys_from_document(doc, did)
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                continue  # unreachable/invalid DID doc contributes no keys (fail closed)
            if document_status(doc) == "active":
                keys.update(ks)
            else:
                revoked.update(ks)
        self._keys, self._revoked = keys, revoked
        self._fetched_at = self.clock()

    def _key(self, kid: str) -> bytes | None:
        stale = self._fetched_at is None or self.clock() - self._fetched_at > self.key_ttl
        if kid not in self._keys or stale:
            self.refresh_keys()
        return self._keys.get(kid)

    def verify(self, signed_message: Any, expected_verifier_id: str | None = None,
               require_tier: str | None = None) -> VerifyResult:
        expected_verifier_id = expected_verifier_id or self.verifier_id
        try:
            check(signed_message)
            validate_message(signed_message, with_sig=True)
            sig = base64.b64decode(signed_message["sig"], validate=True)
            msg = signing_bytes(signed_message)
        except (CanonError, SchemaError, binascii.Error, ValueError):
            return _err("schema_invalid")
        y = self._key(signed_message["key_id"])
        if y is None:
            return _err("revoked" if signed_message["key_id"] in self._revoked
                        else "unknown_key")
        try:
            VerifyKey(y).verify(msg, sig)  # standard Ed25519
        except (BadSignatureError, ValueError):
            return _err("bad_sig")
        if signed_message["verifier_id"] != expected_verifier_id:
            return _err("wrong_verifier")
        now = int(self.clock())
        if not (signed_message["iat"] - self.skew <= now <= signed_message["exp"] + self.skew):
            return _err("expired")
        if require_tier is not None and signed_message.get("tier") != require_tier:
            return _err("tier_required")
        rk = (signed_message["key_id"], signed_message["nonce"])
        with self._lock:
            self._replay = {k: e for k, e in self._replay.items() if e + self.skew >= now}
            if rk in self._replay:
                return _err("replay")
            self._replay[rk] = signed_message["exp"]
        return OK
