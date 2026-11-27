"""Thin client for the Rust FROST sidecar. FROST objects are opaque JSON."""
from __future__ import annotations

import base64
from typing import Any

import httpx


class SidecarError(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(f"{status} {code}")
        self.status = status
        self.code = code


class SidecarClient:
    def __init__(self, base_url: str, timeout: float = 5.0):
        self._c = httpx.Client(base_url=base_url, timeout=timeout)

    def close(self) -> None:
        self._c.close()

    def _post(self, path: str, body: dict | None = None) -> dict:
        r = self._c.post(path, json=body or {})
        if r.status_code != 200:
            try:
                code = r.json().get("error", "unknown")
            except ValueError:
                code = r.text[:80]
            raise SidecarError(r.status_code, code)
        return r.json()

    def round1(self) -> tuple[str, Any]:
        r = self._post("/round1")
        return r["session_id"], r["commitments"]

    def signing_package(self, commitments: dict[str, Any], message: bytes) -> Any:
        r = self._post("/signing_package", {
            "commitments": commitments,
            "message_b64": base64.b64encode(message).decode(),
        })
        return r["signing_package"]

    def round2(self, session_id: str, signing_package: Any, expected_message: bytes) -> Any:
        r = self._post("/round2", {
            "session_id": session_id,
            "signing_package": signing_package,
            "expected_message_b64": base64.b64encode(expected_message).decode(),
        })
        return r["signature_share"]

    def aggregate(self, signing_package: Any, shares: dict[str, Any]) -> bytes:
        r = self._post("/aggregate", {"signing_package": signing_package, "shares": shares})
        return base64.b64decode(r["signature_b64"])

    def pubkey(self) -> bytes:
        r = self._c.get("/pubkey")
        r.raise_for_status()
        return bytes.fromhex(r.json()["verifying_key_hex"])
