"""User-device signing operations with K_U (software stand-in for a passkey).

Only this module (running on the user's device) ever touches K_U's private key.
"""
from __future__ import annotations

import base64
from pathlib import Path

from nacl.signing import SigningKey

from ibtc_common.jcs import jcs, sha256
from ibtc_common.messages import approval_digest


class UserDevice:
    def __init__(self, sk: SigningKey):
        self._sk = sk

    @classmethod
    def load(cls, path: str | Path = "keys/user_device/ku_sk.hex") -> UserDevice:
        return cls(SigningKey(bytes.fromhex(Path(path).read_text().strip())))

    @classmethod
    def generate(cls) -> UserDevice:
        return cls(SigningKey.generate())

    @property
    def pubkey(self) -> bytes:
        return self._sk.verify_key.encode()

    def _sign(self, digest: bytes) -> str:
        return base64.b64encode(self._sk.sign(digest).signature).decode()

    def sign_envelope(self, env: dict) -> dict:
        """Return env with user_sig = Ed25519_K_U(SHA-256(JCS(env minus user_sig)))."""
        body = {k: v for k, v in env.items() if k != "user_sig"}
        return {**body, "user_sig": self._sign(sha256(jcs(body)))}

    def approve(self, m: dict) -> str:
        """Approval of a human-tier action: signature over SHA-256(JCS(m))."""
        return self._sign(approval_digest(m))

    def sign_command(self, cmd: dict) -> str:
        """Signature for control commands such as freeze: over SHA-256(JCS(cmd))."""
        return self._sign(sha256(jcs(cmd)))
