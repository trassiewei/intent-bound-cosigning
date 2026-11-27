"""Start/stop the evaluation's own sidecars (fresh keys in a temp dir)."""
from __future__ import annotations

import tempfile
from contextlib import contextmanager
from pathlib import Path

from .procs import SidecarProc, keygen


@contextmanager
def sidecars():
    with tempfile.TemporaryDirectory(prefix="ibtc-eval-") as d:
        d = Path(d)
        keys = d / "keys"
        keygen(keys)
        work = d / "work"
        work.mkdir()
        a = SidecarProc("agent", keys / "agent/key_package.json", keys / "pubkey_package.json",
                        work)
        g = SidecarProc("guard", keys / "guard/key_package.json", keys / "pubkey_package.json",
                        work)
        try:
            yield a, g, keys
        finally:
            a.stop()
            g.stop()
