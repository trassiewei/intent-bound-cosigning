"""Signing latency (excluding human time) and message size: B1 vs A+G FROST.

Ours is measured end-to-end through real processes: LLM-facing request_action on A ->
A's sidecar -> G over mutual TLS 1.3 (policy + budget + its sidecar) -> aggregate.
"""
from __future__ import annotations

import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from nacl.signing import SigningKey

from baselines.base import AIR, SimUser, World, payment
from baselines.keyholder import B4
from ibtc_common.jcs import jcs
from ibtc_common.messages import attach_sig, build_message, key_id, signing_bytes
from user_device.device import UserDevice

from .procs import ROOT, free_port

REF_ACTION = payment(AIR, 48900, ref="order-7781", desc="NYC-SFO 2026-12-03")


def _uvicorn(module: str, port: int, env: dict, log: Path) -> subprocess.Popen:
    f = open(log, "wb")  # noqa: SIM115
    return subprocess.Popen([sys.executable, "-m", "uvicorn", module, "--host", "127.0.0.1",
                             "--port", str(port), "--log-level", "warning"],
                            cwd=ROOT, env={**os.environ, **env}, stdout=f, stderr=f)


def _wait(url: str) -> None:
    for _ in range(200):
        try:
            if httpx.get(url, timeout=0.5).status_code < 500:
                return
        except httpx.HTTPError:
            time.sleep(0.05)
    raise RuntimeError(f"timeout: {url}")


def pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, round(p / 100 * (len(xs) - 1)))]


def run(a, g, n: int = 1000) -> tuple[list[dict], list[dict]]:
    samples: list[dict] = []
    # ---- B1: one local Ed25519 signature (incl. message assembly + JCS)
    sk = SigningKey.generate()
    kid = key_id(sk.verify_key.encode())
    for i in range(n):
        t = time.perf_counter()
        m = build_message(payment(AIR, 100, ref=f"b1-{i}"), AIR, kid, iat=int(time.time()))
        attach_sig(m, sk.sign(signing_bytes(m)).signature)
        samples.append({"scheme": "B1", "i": i, "ms": (time.perf_counter() - t) * 1000})

    # ---- Ours: full stack in separate processes
    with tempfile.TemporaryDirectory(prefix="ibtc-lat-") as d:
        d = Path(d)
        gp, tp, ap = free_port(), free_port(), free_port()
        tls = d / "tls"
        subprocess.run([str(ROOT / "scripts/tls.sh"), str(tls)], check=True,
                       capture_output=True)
        glog = open(d / "guard.log", "wb")  # noqa: SIM115
        guard = subprocess.Popen([sys.executable, "-m", "guard.serve"], cwd=ROOT, env={
            **os.environ, "IBTC_GUARD_PORT": str(gp), "IBTC_GUARD_AGENT_PORT": str(tp),
            "IBTC_TLS_DIR": str(tls), "IBTC_GUARD_SIDECAR": g.url, "IBTC_RUN_DIR": str(d),
            "IBTC_POLICY": str(ROOT / "config/policy_bench.yaml")}, stdout=glog, stderr=glog)
        agent = _uvicorn("agent_signer.main:app", ap, {
            "IBTC_AGENT_SIDECAR": a.url, "IBTC_GUARD_URL": f"https://127.0.0.1:{tp}",
            "IBTC_TLS_DIR": str(tls)}, d / "agent.log")
        try:
            _wait(f"http://127.0.0.1:{gp}/.well-known/did.json")
            _wait(f"http://127.0.0.1:{ap}/docs")
            dev = UserDevice.generate()
            gc = httpx.Client(base_url=f"http://127.0.0.1:{gp}", timeout=10)
            gc.post("/v1/device", json={"pubkey_hex": dev.pubkey.hex()})
            now = int(time.time())
            env = {"intent_id": "int-bench", "allowed": [{
                "type": "payment", "payees": [AIR], "max_total": {"value": 10**12,
                                                                  "currency": "USD"},
                "max_count": 10**7}], "window": {"nbf": now - 60, "exp": now + 86400}}
            assert gc.post("/v1/intents", json=dev.sign_envelope(env)).status_code == 200
            ac = httpx.Client(base_url=f"http://127.0.0.1:{ap}", timeout=10)
            for i in range(20):   # warm-up
                ac.post("/v1/request_action", json={"action": payment(AIR, 100, ref=f"w{i}"),
                                                    "verifier_id": AIR})
            for i in range(n):
                t = time.perf_counter()
                r = ac.post("/v1/request_action", json={
                    "action": payment(AIR, 100, ref=f"o-{i}"), "verifier_id": AIR})
                samples.append({"scheme": "Ours", "i": i,
                                "ms": (time.perf_counter() - t) * 1000})
                assert r.status_code == 200, r.text
            # one signature over the reference action, for the size comparison
            last = ac.post("/v1/request_action", json={"action": REF_ACTION,
                                                       "verifier_id": AIR}).json()["signed_message"]
        finally:
            guard.terminate()
            agent.terminate()
            guard.wait(5)
            agent.wait(5)

    # ---- message sizes (JCS bytes on the wire inside the NLIP sub-message)
    action = REF_ACTION
    m = build_message(action, AIR, kid, iat=int(time.time()))
    b1 = attach_sig(m, sk.sign(signing_bytes(m)).signature)
    w = World(now=int(time.time()), cap=60000, payees=[AIR])
    b4 = B4(w, SimUser(w)).request(action, AIR).signed
    sizes = [
        {"scheme": "unsigned_action", "bytes": len(jcs(action))},
        {"scheme": "B1", "bytes": len(jcs(b1))},
        {"scheme": "B4", "bytes": len(jcs(b4))},
        {"scheme": "Ours", "bytes": len(jcs(last))},
    ]
    return samples, sizes


def summary(samples: list[dict]) -> list[dict]:
    out = []
    for s in ("B1", "Ours"):
        xs = [x["ms"] for x in samples if x["scheme"] == s]
        out.append({"scheme": s, "n": len(xs), "p50_ms": round(pct(xs, 50), 3),
                    "p95_ms": round(pct(xs, 95), 3), "mean_ms": round(statistics.mean(xs), 3)})
    return out
