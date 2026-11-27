import os
import shutil
import subprocess
from pathlib import Path

import pytest

from eval.procs import ROOT, SIDECAR_BIN, SidecarProc, keygen


@pytest.fixture(scope="session")
def keydir(tmp_path_factory) -> Path:
    if not SIDECAR_BIN.exists():
        subprocess.run(["make", "sidecar"], cwd=ROOT, check=True)
    d = tmp_path_factory.mktemp("keys")
    keygen(d)
    return d


@pytest.fixture(scope="session")
def sidecars(keydir, tmp_path_factory):
    work = tmp_path_factory.mktemp("sc")
    a = SidecarProc("agent", keydir / "agent/key_package.json", keydir / "pubkey_package.json", work)
    g = SidecarProc("guard", keydir / "guard/key_package.json", keydir / "pubkey_package.json", work)
    yield a, g
    a.stop()
    g.stop()


@pytest.fixture
def isolated_sidecar(keydir, tmp_path):
    """A sidecar whose cwd/HOME/TMPDIR and key files all live in one fresh directory."""
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    for rel in ["agent/key_package.json", "pubkey_package.json"]:
        (sandbox / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(keydir / rel, sandbox / rel)
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(sandbox), "TMPDIR": str(sandbox)}
    p = SidecarProc("agent", sandbox / "agent/key_package.json", sandbox / "pubkey_package.json",
                    sandbox, env=env)
    yield p, sandbox
    p.stop()


# --------------------------------------------------------------------- full system


class FakeClock:
    def __init__(self, t: float = 1795100100.0):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float) -> None:
        self.t += s


AIR = "did:web:air.example"
HOTEL = "did:web:hotel.example"
EVIL = "did:web:evil.example"
GUARD_DID = "did:web:localhost%3A8100"


def payment(value=48900, payee=AIR, name="Example Air", currency="USD", ref="order-7781",
            desc="NYC-SFO 2026-12-03"):
    return {"schema": "ibtc/payment@1", "type": "payment",
            "payee": {"id": payee, "verified_name": name},
            "amount": {"value": value, "currency": currency}, "ref": ref, "desc": desc}


def default_envelope(clock, intent_id="int-01", max_total=60000, max_count=1):
    return {
        "intent_id": intent_id,
        "allowed": [{"type": "payment", "payees": [AIR],
                     "max_total": {"value": max_total, "currency": "USD"},
                     "max_count": max_count}],
        "window": {"nbf": int(clock()) - 100, "exp": int(clock()) + 172800},
    }


class System:
    """G, A and V wired together in-process; sidecars are real processes."""

    def __init__(self, sidecars, with_intent=True, policy=None, **intent_kw):
        from fastapi.testclient import TestClient

        from agent_signer.app import AgentConfig, AgentSigner
        from guard.app import GuardConfig, create_app
        from ibtc_common.didweb import DidWebResolver
        from ibtc_common.sidecar import SidecarClient
        from user_device.device import UserDevice
        from verifier.lib import Verifier

        a_proc, g_proc = sidecars
        self.clock = FakeClock()
        self.device = UserDevice.generate()
        self.g_sidecar = SidecarClient(g_proc.url)
        self.a_sidecar = SidecarClient(a_proc.url)
        cfg = GuardConfig(clock=self.clock)
        for section, values in (policy or {}).items():
            cfg.policy[section] = {**cfg.policy.get(section, {}), **values}
        self.cfg = cfg
        self.guard_app = create_app(cfg, sidecar=self.g_sidecar)
        self.guard = TestClient(self.guard_app)
        assert self.guard.post("/v1/device",
                               json={"pubkey_hex": self.device.pubkey.hex()}).status_code == 200
        self.agent = AgentSigner(AgentConfig(clock=self.clock), sidecar=self.a_sidecar,
                                 guard=self.guard)
        self.resolver = DidWebResolver(clients={GUARD_DID: self.guard})
        self.verifiers = {
            did: Verifier(did, [GUARD_DID], resolver=self.resolver, clock=self.clock)
            for did in (AIR, HOTEL, EVIL)
        }
        if with_intent:
            self.submit_intent(default_envelope(self.clock, **intent_kw))

    def a_post(self, path, **kw):
        """Call G as A (i.e. with s_A's channel proof): what a compromised A can do."""
        return self.guard.post(path, auth=self.agent.auth, **kw)

    def a_get(self, path, **kw):
        return self.guard.get(path, auth=self.agent.auth, **kw)

    def submit_intent(self, env):
        return self.guard.post("/v1/intents", json=self.device.sign_envelope(env))


LENIENT = {"human": {"max_pending": 1000}}


@pytest.fixture
def system(sidecars):
    return System(sidecars, policy=LENIENT)
