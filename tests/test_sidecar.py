"""M1: sidecar tests (also SP1: FROST output verifies under standard Ed25519/PyNaCl)."""
import hashlib
import os
from pathlib import Path

import pytest
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from ibtc_common.sidecar import SidecarClient, SidecarError

MSG = b'{"action":{"type":"payment"},"nonce":"n1","v":1}'


def cosign(a: SidecarClient, g: SidecarClient, msg: bytes, g_expected: bytes | None = None):
    sid_a, comm_a = a.round1()
    sid_g, comm_g = g.round1()
    pkg = a.signing_package({"A": comm_a, "G": comm_g}, msg)
    share_g = g.round2(sid_g, pkg, g_expected if g_expected is not None else msg)
    share_a = a.round2(sid_a, pkg, msg)
    return a.aggregate(pkg, {"A": share_a, "G": share_g})


@pytest.fixture
def clients(sidecars):
    a, g = sidecars
    ca, cg = SidecarClient(a.url), SidecarClient(g.url)
    yield ca, cg
    ca.close()
    cg.close()


def test_two_of_three_sign_verifies(clients):
    a, g = clients
    y = a.pubkey()
    assert y == g.pubkey() and len(y) == 32
    for i in range(5):
        msg = MSG + str(i).encode()
        sig = cosign(a, g, msg)
        assert len(sig) == 64
        VerifyKey(y).verify(msg, sig)  # standard Ed25519 (libsodium) -- SP1
        with pytest.raises(BadSignatureError):
            VerifyKey(y).verify(msg + b"x", sig)


def test_single_share_cannot_aggregate(clients):
    a, g = clients
    sid_a, comm_a = a.round1()
    # A alone cannot even form a signing package below the threshold...
    with pytest.raises(SidecarError) as e:
        a.signing_package({"A": comm_a}, MSG)
    assert e.value.code == "not_enough_signers"
    # ...nor aggregate from its own share only.
    _sid_g, comm_g = g.round1()
    pkg = a.signing_package({"A": comm_a, "G": comm_g}, MSG)
    share_a = a.round2(sid_a, pkg, MSG)
    with pytest.raises(SidecarError) as e:
        a.aggregate(pkg, {"A": share_a})
    assert e.value.code == "not_enough_signers"
    # A forging G's share by duplicating its own share fails cheater detection.
    with pytest.raises(SidecarError) as e:
        a.aggregate(pkg, {"A": share_a, "G": share_a})
    assert e.value.code == "aggregate_failed"
    # The guard sidecar refuses coordinator operations entirely.
    with pytest.raises(SidecarError) as e:
        g.signing_package({"A": comm_a, "G": comm_g}, MSG)
    assert e.value.status == 403


def test_round2_rejects_unexpected_message(clients):
    a, g = clients
    with pytest.raises(SidecarError) as e:
        cosign(a, g, b'{"amount":999999}', g_expected=MSG)
    assert e.value.code == "message_mismatch"


def test_nonce_single_use(clients):
    a, g = clients
    _sid_a, comm_a = a.round1()
    sid_g, comm_g = g.round1()
    pkg = a.signing_package({"A": comm_a, "G": comm_g}, MSG)
    g.round2(sid_g, pkg, MSG)
    # Same session, same message: refused.
    with pytest.raises(SidecarError) as e:
        g.round2(sid_g, pkg, MSG)
    assert e.value.code == "unknown_or_used_session"
    # Same session, different message (the nonce-reuse attack): refused.
    pkg2 = a.signing_package({"A": comm_a, "G": comm_g}, MSG + b"2")
    with pytest.raises(SidecarError):
        g.round2(sid_g, pkg2, MSG + b"2")
    # A failed attempt also burns the session.
    sid_g2, comm_g2 = g.round1()
    pkg3 = a.signing_package({"A": comm_a, "G": comm_g2}, MSG)
    with pytest.raises(SidecarError):
        g.round2(sid_g2, pkg3, b"other")
    with pytest.raises(SidecarError) as e:
        g.round2(sid_g2, pkg3, MSG)
    assert e.value.code == "unknown_or_used_session"
    # A package built with someone else's commitments for our slot is refused.
    sid_g3, _ = g.round1()
    with pytest.raises(SidecarError) as e:
        g.round2(sid_g3, pkg, MSG)
    assert e.value.code == "commitment_mismatch"


def _snapshot(root: Path) -> dict:
    out = {}
    for p in sorted(root.rglob("*")):
        st = p.lstat()
        out[str(p)] = (st.st_size, st.st_mtime_ns,
                       hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None)
    return out


def test_sidecar_writes_nothing_to_disk(isolated_sidecar, sidecars):
    proc, sandbox = isolated_sidecar
    _, g_proc = sidecars
    a, g = SidecarClient(proc.url), SidecarClient(g_proc.url)
    before = _snapshot(sandbox)
    secrets = []
    for i in range(3):
        sid_a, comm_a = a.round1()
        sid_g, comm_g = g.round1()
        pkg = a.signing_package({"A": comm_a, "G": comm_g}, MSG + bytes([i]))
        sh_g = g.round2(sid_g, pkg, MSG + bytes([i]))
        sh_a = a.round2(sid_a, pkg, MSG + bytes([i]))
        a.aggregate(pkg, {"A": sh_a, "G": sh_g})
        secrets += [comm_a["hiding"], comm_a["binding"], sh_a["share"], sid_a]
    a.round1()  # leave a live nonce in memory
    assert _snapshot(sandbox) == before, "sidecar created or modified files"
    # No regular file is held open (no nonce/state files). fds 1/2 are the
    # stdout/stderr capture the test harness itself attached.
    fd_dir = Path(f"/proc/{proc.proc.pid}/fd")
    for fd in os.listdir(fd_dir):
        if fd in ("1", "2"):
            continue
        target = os.readlink(fd_dir / fd)
        assert not target.startswith("/") or target.startswith("/dev/"), target
    # Logs never contain nonce commitments, shares or session ids.
    log = proc.log()
    for s in secrets:
        assert s not in log
    kp = (sandbox / "agent/key_package.json").read_text()
    assert '"signing_share"' in kp
    a.close()
    g.close()
