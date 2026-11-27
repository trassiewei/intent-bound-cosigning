"""Share-bound channel authentication.

A party proves "I hold share i" by an Ed25519 signature made with s_i, verified against
its public verifying share V_i (published in the FROST public key package). No separate
channel credential exists, so refreshing shares also rotates channel credentials, and a
stolen pre-refresh share can no longer even reach G.

Header:  IBTC-Auth: <party>;<ts>;<nonce>;<b64 sig>
Signed:  "ibtc-chan/1\\n" + METHOD + "\\n" + PATH + "\\n" + ts + "\\n" + nonce + "\\n" + sha256(body)
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import threading
import time
from collections.abc import Callable

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

HEADER = "IBTC-Auth"
WINDOW = 60


def transcript(method: str, path: str, ts: int, nonce: str, body: bytes) -> bytes:
    return (f"ibtc-chan/1\n{method.upper()}\n{path}\n{ts}\n{nonce}\n"
            f"{hashlib.sha256(body).hexdigest()}").encode()


def role_proof_message(purpose: str, digest: bytes) -> bytes:
    """Message for one-off role proofs (e.g. R authorising device recovery)."""
    return f"ibtc-role/1\n{purpose}\n".encode() + digest


class ShareAuth:
    """Request signer usable as `auth=` with httpx (and the httpx fork Starlette's
    TestClient uses): signs each request with a share via its sidecar's /prove."""

    def __init__(self, party: str, prover, clock: Callable[[], float] = time.time):
        self.party, self.prover, self.clock = party, prover, clock

    def __call__(self, request):
        body = request.read()
        ts, nonce = int(self.clock()), secrets.token_hex(12)
        msg = transcript(request.method, request.url.path, ts, nonce, body)
        sig = base64.b64encode(self.prover.prove(msg)).decode()
        request.headers[HEADER] = f"{self.party};{ts};{nonce};{sig}"
        return request


class ShareAuthVerifier:
    def __init__(self, clock: Callable[[], float] = time.time):
        self.clock = clock
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def verify(self, header: str | None, method: str, path: str, body: bytes,
               shares: dict[str, bytes], party: str) -> bool:
        if not header:
            return False
        try:
            who, ts_s, nonce, sig = header.split(";", 3)
            ts = int(ts_s)
            if who != party or who not in shares:
                return False
            now = int(self.clock())
            if abs(now - ts) > WINDOW:
                return False
            VerifyKey(shares[who]).verify(transcript(method, path, ts, nonce, body),
                                          base64.b64decode(sig, validate=True))
        except (ValueError, BadSignatureError, TypeError):
            return False
        with self._lock:
            self._seen = {k: t for k, t in self._seen.items() if t >= now - WINDOW}
            if nonce in self._seen:
                return False
            self._seen[nonce] = ts
        return True
