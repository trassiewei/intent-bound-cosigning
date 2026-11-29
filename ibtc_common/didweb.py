"""Minimal did:web support: DID document construction and resolution.

Y is published only in the DID document served by G (SPEC Q1 / constraint 6).
For the local demo, did:web:localhost%3APORT resolves over plain http; this is
a documented simulation (production did:web is https-only).
"""
from __future__ import annotations

import base64
from urllib.parse import unquote

import httpx

from .messages import key_id


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def did_to_url(did: str) -> str:
    if not did.startswith("did:web:"):
        raise ValueError("not did:web")
    parts = [unquote(p) for p in did[len("did:web:"):].split(":")]
    host, path = parts[0], parts[1:]
    scheme = "http" if host.split(":")[0] in ("localhost", "127.0.0.1") else "https"
    suffix = "/".join(path) + "/did.json" if path else ".well-known/did.json"
    return f"{scheme}://{host}/{suffix}"


def did_document(did: str, y: bytes, status: str = "active",
                 valid_until: int | None = None) -> dict:
    vm = f"{did}#ibtc-{key_id(y)[:16]}"
    return {
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"],
        "id": did,
        "verificationMethod": [{
            "id": vm,
            "type": "JsonWebKey2020",
            "controller": did,
            "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": _b64u(y)},
        }],
        "assertionMethod": [vm],
        "ibtc": {"key_id": key_id(y), "status": status,
                 **({"valid_until": valid_until} if valid_until is not None else {})},
    }


def party_document(did: str, pk: bytes) -> dict:
    """DID document of a counterparty (merchant): one Ed25519 authentication key."""
    vm = f"{did}#auth-{key_id(pk)[:16]}"
    return {"@context": ["https://www.w3.org/ns/did/v1"], "id": did,
            "verificationMethod": [{"id": vm, "type": "JsonWebKey2020", "controller": did,
                                    "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519",
                                                     "x": _b64u(pk)}}],
            "authentication": [vm]}


def document_valid_until(doc: dict) -> int | None:
    v = doc.get("ibtc", {}).get("valid_until")
    return v if isinstance(v, int) else None


def document_status(doc: dict) -> str:
    return doc.get("ibtc", {}).get("status", "active")


def keys_from_document(doc: dict, did: str, relation: str = "assertionMethod") -> dict[str, bytes]:
    """Return {key_id: Y} for the Ed25519 assertion keys in a DID document (any status;
    callers check `document_status`)."""
    if doc.get("id") != did:
        raise ValueError("DID document id mismatch")
    assertion = set(doc.get(relation, []))
    out = {}
    for vm in doc.get("verificationMethod", []):
        jwk = vm.get("publicKeyJwk", {})
        if vm.get("id") in assertion and jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
            y = _unb64u(jwk["x"])
            if len(y) == 32:
                out[key_id(y)] = y
    return out


class DidWebResolver:
    """Fetches DID documents. `client` may be any httpx.Client (e.g. a TestClient)."""

    def __init__(self, client: httpx.Client | None = None, clients: dict | None = None):
        self._client = client or httpx.Client(timeout=5.0)
        self._clients = clients or {}  # optional per-DID client override (tests)

    def resolve(self, did: str) -> dict:
        return self.fetch(did, did_to_url(did))

    def fetch(self, did: str, url: str) -> dict:
        """GET a URL on the DID's origin (e.g. the receipt endpoint)."""
        # per-DID override, else the override for the DID's host (path-based DIDs)
        client = self._clients.get(did) or self._clients.get(":".join(did.split(":")[:3]),
                                                             self._client)
        if client is not self._client:  # base_url-bound test client: use path only
            url = "/" + url.split("/", 3)[3]
        r = client.get(url)
        if r.status_code != 200:     # library-independent (httpx or Starlette's fork)
            raise ValueError(f"{url}: HTTP {r.status_code}")
        return r.json()


def base_url(did: str) -> str:
    """Where a DID's services live: the origin for did:web:<host>, or the DID's path for
    path-based identifiers (did:web:<host>:p:<label> -> https://<host>/p/<label>)."""
    url = did_to_url(did)
    return url[: -len("/.well-known/did.json")] if url.endswith("/.well-known/did.json") \
        else url[: -len("/did.json")]


def origin(did: str) -> str:
    """https://host[:port] of a did:web identifier."""
    return "/".join(did_to_url(did).split("/", 3)[:3])
