"""Clients for the Rust FROST sidecar: HTTP (A, G) and offline CLI (R). FROST objects
are opaque JSON."""
from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path
from typing import Any, ClassVar

import httpx

SIDECAR_BIN = Path(__file__).resolve().parent.parent / "sidecar/target/release/sidecar"


class SidecarError(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(f"{status} {code}")
        self.status = status
        self.code = code


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _tw(tweak: tuple[bytes, bytes] | None) -> dict:
    """Pairwise rerandomization (t, a): share i is shifted by t + a·i (pairwise.py)."""
    if tweak is None:
        return {}
    return {"tweak_hex": tweak[0].hex(), "tweak_slope_hex": tweak[1].hex()}


class _ShareOps:
    """Operations common to every share holder."""

    def _call(self, op: str, body: dict | None = None) -> dict:
        raise NotImplementedError

    def info(self) -> dict:
        return self._call("pubkey")

    def pubkey(self) -> bytes:
        return bytes.fromhex(self.info()["verifying_key_hex"])

    def verifying_shares(self) -> dict[str, bytes]:
        return {k: bytes.fromhex(v) for k, v in self.info()["verifying_shares"].items()}

    def prove(self, message: bytes, tweak: tuple[bytes, bytes] | None = None) -> bytes:
        """Ed25519 proof with this share (or its pairwise-derived share s_i + t)."""
        body = {"message_b64": _b64(message), **_tw(tweak)}
        return base64.b64decode(self._call("prove", body)["signature_b64"])

    def refresh_apply(self, zero_share: Any, pubkey_package: Any) -> dict:
        return self._call("refresh-apply", {"zero_share": zero_share,
                                            "pubkey_package": pubkey_package})

    def repair_part1(self, helpers: list[str], participant: str) -> dict:
        return self._call("repair-part1", {"helpers": helpers,
                                           "participant": participant})["deltas"]

    def repair_part2(self, deltas: list[Any]) -> Any:
        return self._call("repair-part2", {"deltas": deltas})["sigma"]


class SidecarClient(_ShareOps):
    PATHS: ClassVar[dict[str, str]] = {"pubkey": "/pubkey", "prove": "/prove", "refresh-deal": "/refresh/deal",
             "refresh-apply": "/refresh/apply", "repair-part1": "/repair/part1",
             "repair-part2": "/repair/part2", "repair-part3": "/repair/part3"}

    def __init__(self, base_url: str, timeout: float = 5.0):
        self._c = httpx.Client(base_url=base_url, timeout=timeout)

    def close(self) -> None:
        self._c.close()

    def _post(self, path: str, body: dict | None = None) -> dict:
        r = self._c.post(path, json=body or {}) if path != "/pubkey" else self._c.get(path)
        if r.status_code != 200:
            try:
                code = r.json().get("error", "unknown")
            except ValueError:
                code = r.text[:80]
            raise SidecarError(r.status_code, code)
        return r.json()

    def _call(self, op: str, body: dict | None = None) -> dict:
        return self._post(self.PATHS[op], body)

    def round1(self) -> tuple[str, Any]:
        r = self._post("/round1")
        return r["session_id"], r["commitments"]

    def signing_package(self, commitments: dict[str, Any], message: bytes) -> Any:
        return self._post("/signing_package", {"commitments": commitments,
                                               "message_b64": _b64(message)})["signing_package"]

    def round2(self, session_id: str, signing_package: Any, expected_message: bytes,
               tweak: tuple[bytes, bytes] | None = None) -> Any:
        return self._post("/round2", {"session_id": session_id,
                                      "signing_package": signing_package,
                                      "expected_message_b64": _b64(expected_message),
                                      **_tw(tweak)})["signature_share"]

    def aggregate(self, signing_package: Any, shares: dict[str, Any],
                  tweak: tuple[bytes, bytes] | None = None) -> bytes:
        r = self._post("/aggregate", {"signing_package": signing_package, "shares": shares,
                                      **_tw(tweak)})
        return base64.b64decode(r["signature_b64"])

    def refresh_deal(self) -> dict:
        return self._call("refresh-deal")

    def repair_part3(self, sigmas: list[Any]) -> dict:
        return self._call("repair-part3", {"sigmas": sigmas})


class OfflineShare(_ShareOps):
    """R: the recovery share lives in a file and is used only by short-lived CLI calls."""

    def __init__(self, key: Path, pubkey: Path, role: str = "recovery"):
        self.key, self.pubkey_path, self.role = Path(key), Path(pubkey), role

    def _call(self, op: str, body: dict | None = None) -> dict:
        p = subprocess.run(
            [str(SIDECAR_BIN), "offline", "--role", self.role, "--key", str(self.key),
             "--pubkey", str(self.pubkey_path), "--op", op],
            input=json.dumps(body or {}), capture_output=True, text=True, check=False)
        if p.returncode != 0:
            raise SidecarError(400, p.stderr.strip().removeprefix("error: "))
        return json.loads(p.stdout)
