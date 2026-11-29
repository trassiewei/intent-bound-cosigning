"""V-side library: standard Ed25519 verification + replay cache + did:web keys.

    v = Verifier("did:web:air.example", trusted_dids=["did:web:localhost%3A8100"])
    v.verify(signed_message, "did:web:air.example", require_tier=None) -> VerifyResult

Y is taken ONLY from the trusted DIDs' did:web documents (SPEC constraint 6);
anything an agent card says about keys is ignored.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from ibtc_common.checkpoint import verified_checkpoint
from ibtc_common.didweb import (
    DidWebResolver,
    base_url,
    document_status,
    document_valid_until,
    keys_from_document,
)
from ibtc_common.jcs import CanonError, check
from ibtc_common.merkle import entry_hash, verify_consistency, verify_inclusion
from ibtc_common.messages import signing_bytes
from ibtc_common.schema import SchemaError, validate_message

CLOCK_SKEW = 30
CODES = ("bad_sig", "wrong_verifier", "expired", "replay", "unknown_key",
         "tier_required", "schema_invalid", "revoked", "identity_expired", "no_receipt",
         "log_fork")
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
                 key_ttl: int = KEY_TTL, require_receipt: bool = False,
                 check_consistency: bool | None = None):
        self.verifier_id = verifier_id
        self.trusted_dids = list(trusted_dids)
        self.resolver = resolver or DidWebResolver()
        self.clock = clock
        self.skew = skew
        self.key_ttl = key_ttl
        # Opt-in accountability: accept only signatures the user's guard has logged.
        self.require_receipt = require_receipt
        self.witnessed: list[dict] = []     # checkpoints seen (evidence against forks)
        # Each newly seen signed checkpoint must extend the last one (RFC 6962 consistency
        # proof); otherwise the DID is distrusted and both signed checkpoints are kept as
        # evidence. On by default for accountability-minded (receipt-requiring) verifiers.
        self.check_consistency = require_receipt if check_consistency is None \
            else check_consistency
        self.last_checkpoint: dict[str, dict] = {}
        self.forks: dict[str, dict] = {}    # did -> {"old": cp, "new": cp}
        self._key_did: dict[str, str] = {}
        self._keys: dict[str, bytes] = {}
        self._revoked: set[str] = set()
        self._expired: set[str] = set()
        self._valid_until: dict[str, int] = {}
        self._fetched_at: float | None = None
        self._replay: dict[tuple[str, str], int] = {}
        self._lock = threading.Lock()

    def enroll(self, did: str) -> None:
        """Bind a new account identity (e.g. the pairwise DID a customer signed up with).
        Keys still come only from that DID's own did:web document."""
        if did not in self.trusted_dids:
            self.trusted_dids.append(did)
            self._fetched_at = None

    def refresh_keys(self) -> None:
        keys: dict[str, bytes] = {}
        revoked: set[str] = set(self._revoked)   # revocation is permanent once seen
        expired: set[str] = set()                # expiry is not: the user may renew
        for did in self.trusted_dids:
            try:
                doc = self.resolver.resolve(did)
                ks = keys_from_document(doc, did)
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                continue  # unreachable/invalid DID doc contributes no keys (fail closed)
            for k in ks:
                self._key_did[k] = did
            if self.check_consistency and self._witness(did, doc) is None:
                continue  # forked or unsigned log: no keys from this DID
            vu = document_valid_until(doc)
            for k in ks:
                if vu is not None:
                    self._valid_until[k] = vu
                else:
                    self._valid_until.pop(k, None)
            status = document_status(doc)
            if status == "active":
                keys.update(ks)
            elif status == "expired":
                expired.update(ks)
            else:
                revoked.update(ks)
        self._keys, self._revoked, self._expired = keys, revoked, expired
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
        kid = signed_message["key_id"]
        if y is None:
            if kid in self._revoked:
                return _err("revoked")
            if self._key_did.get(kid) in self.forks:
                return _err("log_fork")
            return _err("identity_expired" if kid in self._expired else "unknown_key")
        try:
            VerifyKey(y).verify(msg, sig)  # standard Ed25519
        except (BadSignatureError, ValueError):
            return _err("bad_sig")
        if signed_message["verifier_id"] != expected_verifier_id:
            return _err("wrong_verifier")
        now = int(self.clock())
        # Expiry is enforced locally from the cached document: no fetch, no G needed.
        if kid in self._valid_until and now >= self._valid_until[kid]:
            self.refresh_keys()                  # the user may have renewed meanwhile
            if kid not in self._keys or now >= self._valid_until.get(kid, now + 1):
                return _err("identity_expired")
        if not (signed_message["iat"] - self.skew <= now <= signed_message["exp"] + self.skew):
            return _err("expired")
        if require_tier is not None and signed_message.get("tier") != require_tier:
            return _err("tier_required")
        if self.require_receipt:
            code = self._receipt_ok(signed_message)
            if code:
                return _err(code)
        rk = (signed_message["key_id"], signed_message["nonce"])
        with self._lock:
            self._replay = {k: e for k, e in self._replay.items() if e + self.skew >= now}
            if rk in self._replay:
                return _err("replay")
            self._replay[rk] = signed_message["exp"]
        return OK

    def _witness(self, did: str, doc: dict) -> dict | None:
        """Accept the document's signed checkpoint only if it extends the last one seen."""
        if did in self.forks:
            return None
        cp = verified_checkpoint(doc, did)
        if cp is None:
            return None
        old = self.last_checkpoint.get(did)
        if old is not None and (old["size"], old["root"]) != (cp["size"], cp["root"]):
            proof: list[str] = []
            if 0 < old["size"] < cp["size"]:
                try:
                    proof = self.resolver.fetch(
                        did, f"{base_url(did)}/v1/transparency/consistency"
                             f"?first={old['size']}&second={cp['size']}").get("proof", [])
                except (httpx.HTTPError, ValueError, KeyError, TypeError):
                    return None     # cannot check now: fail closed, retry later
            if not verify_consistency(old["size"], cp["size"], old["root"], cp["root"], proof):
                self.forks[did] = {"old": old, "new": cp}
                return None
        if old is None or cp["size"] >= old["size"]:
            self.last_checkpoint[did] = cp
        return cp

    def _receipt_ok(self, sm: dict) -> str | None:
        """The co-signing record for this exact message is in the user's published log.
        Returns None if so, else an error code."""
        did = self._key_did.get(sm["key_id"])
        if did is None:
            return "no_receipt"
        msg_h = hashlib.sha256(signing_bytes(sm)).hexdigest()
        try:
            rc = self.resolver.fetch(did, f"{base_url(did)}/v1/receipts/{msg_h}")
            doc = self.resolver.resolve(did)
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            return "no_receipt"
        if self.check_consistency:
            cp = self._witness(did, doc)
            if cp is None:
                return "log_fork" if did in self.forks else "no_receipt"
        else:
            cp = doc.get("ibtc", {}).get("checkpoint", {})
        e, inc = rc.get("entry", {}), rc.get("inclusion", {})
        ok = (e.get("event", {}).get("t") == "signed" and e["event"].get("msg_h") == msg_h
              and entry_hash(e) == e.get("h")
              and inc.get("root") == cp.get("root") and inc.get("size") == cp.get("size")
              and verify_inclusion(e["h"], inc["index"], inc["size"], inc["path"], cp["root"]))
        if not ok:
            return "no_receipt"
        self.witnessed.append(cp)
        return None
