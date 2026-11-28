"""TLS for the A<->G channel and the recovery courier (local CA from scripts/tls.sh).

G listens twice: a public HTTP origin (did:web document, receipts, approval pages, user
commands) and a mutual-TLS port for the agent and ceremony endpoints. TLS gives the
channel confidentiality and pins G; it is NOT what authorises A: every A request still
carries a share-bound proof (chanauth), so a stolen TLS client certificate alone, or a
stolen share alone, gets nothing.
"""
from __future__ import annotations

import ssl
from pathlib import Path

import httpx

# Paths G refuses over plain HTTP when TLS is configured (they move share material or
# drive co-signing).
TLS_ONLY_PREFIXES = ("/v1/sign-requests", "/v1/lifecycle/")


def client_context(tls_dir: str | Path, who: str) -> ssl.SSLContext:
    d = Path(tls_dir)
    ctx = ssl.create_default_context(cafile=str(d / "ca.pem"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(str(d / f"{who}.pem"), str(d / f"{who}.key"))
    return ctx


def client(base_url: str, tls_dir: str | Path | None, who: str, timeout: float = 10.0
           ) -> httpx.Client:
    if base_url.startswith("https://") and tls_dir:
        return httpx.Client(base_url=base_url, timeout=timeout,
                            verify=client_context(tls_dir, who))
    return httpx.Client(base_url=base_url, timeout=timeout)
