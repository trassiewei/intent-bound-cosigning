import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parent.parent
SIDECAR_BIN = ROOT / "sidecar" / "target" / "release" / "sidecar"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class SidecarProc:
    def __init__(self, role: str, key: Path, pubkey: Path, cwd: Path, env: dict | None = None):
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.log_path = cwd.parent / f"sidecar-{role}-{self.port}.log"
        self._log = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [str(SIDECAR_BIN), "serve", "--role", role, "--key", str(key),
             "--pubkey", str(pubkey), "--port", str(self.port)],
            cwd=cwd, stdout=self._log, stderr=subprocess.STDOUT, env=env,
        )
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                if httpx.get(self.url + "/pubkey", timeout=0.5).status_code == 200:
                    return
            except httpx.HTTPError:
                time.sleep(0.05)
        self.stop()
        raise RuntimeError(f"sidecar {role} failed to start: {self.log_path.read_text()}")

    def log(self) -> str:
        self._log.flush()
        return self.log_path.read_text()

    def stop(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self._log.close()


def keygen(out: Path) -> None:
    subprocess.run([str(SIDECAR_BIN), "keygen", "--min", "2", "--max", "3", "--out", str(out)],
                   check=True, capture_output=True)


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
