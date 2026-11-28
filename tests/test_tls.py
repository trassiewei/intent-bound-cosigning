"""A<->G over mutual TLS: real processes (G's two listeners, A's HTTP app)."""
import os
import ssl
import subprocess
import sys
import time

import httpx
import pytest

from eval.procs import ROOT, free_port
from ibtc_common.tls import client
from tests.conftest import AIR, default_envelope, payment
from user_device.device import UserDevice


def wait(url, **kw):
    for _ in range(200):
        try:
            httpx.get(url, timeout=0.5, **kw)
            return
        except httpx.HTTPError:
            time.sleep(0.05)
    raise RuntimeError(url)


@pytest.fixture
def stack(sidecars, tmp_path):
    a, g = sidecars
    tls = tmp_path / "tls"
    subprocess.run([str(ROOT / "scripts/tls.sh"), str(tls)], check=True, capture_output=True)
    gp, tp, ap = free_port(), free_port(), free_port()
    env = {**os.environ, "IBTC_GUARD_PORT": str(gp), "IBTC_GUARD_AGENT_PORT": str(tp),
           "IBTC_TLS_DIR": str(tls), "IBTC_GUARD_SIDECAR": g.url, "IBTC_RUN_DIR": str(tmp_path)}
    gproc = subprocess.Popen([sys.executable, "-m", "guard.serve"], cwd=ROOT, env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    aproc = subprocess.Popen([sys.executable, "-m", "uvicorn", "agent_signer.main:app",
                              "--host", "127.0.0.1", "--port", str(ap), "--log-level", "warning"],
                             cwd=ROOT, env={**os.environ, "IBTC_AGENT_SIDECAR": a.url,
                                            "IBTC_GUARD_URL": f"https://127.0.0.1:{tp}",
                                            "IBTC_TLS_DIR": str(tls)},
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait(f"http://127.0.0.1:{gp}/.well-known/did.json")
        wait(f"http://127.0.0.1:{ap}/docs")
        yield gp, tp, ap, tls
    finally:
        gproc.terminate()
        aproc.terminate()
        gproc.wait(5)
        aproc.wait(5)


def test_signing_over_mutual_tls(stack):
    gp, tp, ap, tls = stack
    dev = UserDevice.generate()
    pub = httpx.Client(base_url=f"http://127.0.0.1:{gp}")
    pub.post("/v1/device", json={"pubkey_hex": dev.pubkey.hex()})

    class Clock:
        def __call__(self):
            return time.time()
    assert pub.post("/v1/intents", json=dev.sign_envelope(
        default_envelope(Clock()))).status_code == 200
    out = httpx.post(f"http://127.0.0.1:{ap}/v1/request_action",
                     json={"action": payment(100), "verifier_id": AIR}, timeout=10).json()
    assert out["status"] == "signed"
    # Agent endpoints are refused over the public HTTP listener...
    r = pub.post("/v1/sign-requests", json={})
    assert r.status_code == 403 and r.json()["reason"] == "tls_required"
    assert pub.post("/v1/lifecycle/ceremonies", json={}).json()["reason"] == "tls_required"
    # ...and the TLS listener needs a client certificate from the local CA
    with pytest.raises(httpx.HTTPError):
        httpx.post(f"https://127.0.0.1:{tp}/v1/sign-requests", json={},
                   verify=ssl.create_default_context(cafile=str(tls / "ca.pem")))
    # A TLS certificate alone is not enough either: A must still prove its share
    r = client(f"https://127.0.0.1:{tp}", tls, "agent").post("/v1/sign-requests", json={})
    assert r.status_code == 401 and r.json()["reason"] == "agent_auth_failed"
