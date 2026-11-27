"""Process helpers shared by tests and the evaluation harness."""
from __future__ import annotations

import socket
import subprocess
import time
from pathlib import Path

import httpx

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
        self._log = open(self.log_path, "wb")  # noqa: SIM115 (closed in stop())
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
