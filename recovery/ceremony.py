"""The user's recovery tool: courier for lifecycle ceremonies.

It holds nothing long-term. It is authorised by the user's device (K_U) or, when the
device is lost, by the offline recovery share R, and it moves share material between G,
a (new) A instance and R. It talks to G over mutual TLS (its own client certificate);
material relayed to A and R is not yet encrypted end-to-end to its recipient.

  python -m recovery.ceremony refresh
  python -m recovery.ceremony rotate-agent --agent-sidecar http://127.0.0.1:8201
  python -m recovery.ceremony recover-device --new-key keys/user_device/ku_sk_new.hex
  python -m recovery.ceremony renew                 # extend the identity's validity
  python -m recovery.ceremony revoke --reason "laptop stolen"
"""
from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import time
from pathlib import Path

import httpx

from guard.lifecycle import commit_message
from ibtc_common.chanauth import role_proof_message
from ibtc_common.jcs import jcs
from ibtc_common.sidecar import OfflineShare, SidecarClient
from ibtc_common.tls import client as tls_client
from user_device.device import UserDevice


class CeremonyError(Exception):
    pass


def _cmd(op: str, clock=time.time, **kw) -> dict:
    return {"op": op, "ts": int(clock()), "nonce": secrets.token_hex(16), **kw}


def user_signed(dev: UserDevice, cmd: dict) -> dict:
    return {"cmd": cmd, "sig": dev.sign_command(cmd)}


def r_signed(r: OfflineShare, cmd: dict) -> dict:
    proof = r.prove(role_proof_message(cmd["op"], hashlib.sha256(jcs(cmd)).digest()))
    import base64
    return {"cmd": cmd, "r_proof": base64.b64encode(proof).decode()}


def _ok(r: httpx.Response) -> dict:
    body = r.json()
    if r.status_code != 200 or not body.get("ok", True):
        raise CeremonyError(body.get("reason", f"http_{r.status_code}"))
    return body


def _refresh_steps(guard: httpx.Client, cid: str, a: SidecarClient, r: OfflineShare) -> dict:
    import base64
    deal = _ok(guard.post(f"/v1/lifecycle/{cid}/refresh-deal"))
    pkg, zero = deal["pubkey_package"], deal["zero_shares"]
    a.refresh_apply(zero["A"], pkg)
    r.refresh_apply(zero["R"], pkg)          # R's file is rewritten offline
    proofs = {p: base64.b64encode(s.prove(commit_message(cid, p))).decode()
              for p, s in (("A", a), ("R", r))}
    return _ok(guard.post(f"/v1/lifecycle/{cid}/commit", json={"proofs": proofs}))


def refresh(guard: httpx.Client, dev: UserDevice, a: SidecarClient, r: OfflineShare,
            clock=time.time) -> dict:
    """Routine proactive rotation: A is healthy and keeps running."""
    cid = _ok(guard.post("/v1/lifecycle/ceremonies",
                         json=user_signed(dev, _cmd("refresh", clock))))["ceremony_id"]
    return _refresh_steps(guard, cid, a, r)


def rotate_agent(guard: httpx.Client, dev: UserDevice, new_a: SidecarClient,
                 r: OfflineShare, clock=time.time) -> dict:
    """A is (suspected) compromised. `new_a` is a fresh, unprovisioned instance.

    1. G+R rebuild A's share for new_a (repairable threshold scheme).
    2. All three shares are refreshed; the attacker's copy of the old s_A is now useless,
       and the refresh delta only ever reached the clean instance.
    Y and the did:web document never change; G co-signs nothing until step 2 commits."""
    cid = _ok(guard.post("/v1/lifecycle/ceremonies",
                         json=user_signed(dev, _cmd("rotate_agent", clock))))["ceremony_id"]
    d_g = _ok(guard.post(f"/v1/lifecycle/{cid}/repair-part1", json={"participant": "A"}))[
        "deltas"]
    d_r = r.repair_part1(["G", "R"], "A")
    sigma_g = _ok(guard.post(f"/v1/lifecycle/{cid}/repair-part2",
                             json={"deltas": [d_g["G"], d_r["G"]]}))["sigma"]
    sigma_r = r.repair_part2([d_g["R"], d_r["R"]])
    new_a.repair_part3([sigma_g, sigma_r])
    return _refresh_steps(guard, cid, new_a, r)


def recover_device(guard: httpx.Client, r: OfflineShare, new_dev: UserDevice,
                   clock=time.time) -> dict:
    """Lost device: R authorises a new K_U, which activates after the time lock."""
    cmd = _cmd("rotate_device", clock, new_pubkey=new_dev.pubkey.hex())
    return _ok(guard.post("/v1/lifecycle/device-recovery", json=r_signed(r, cmd)))


def cancel_recovery(guard: httpx.Client, dev: UserDevice, clock=time.time) -> dict:
    return _ok(guard.post("/v1/lifecycle/device-recovery/cancel",
                          json=user_signed(dev, _cmd("cancel_device_recovery", clock))))


def renew(guard: httpx.Client, dev: UserDevice, valid_until: int | None = None,
          clock=time.time) -> dict:
    kw = {"valid_until": valid_until} if valid_until is not None else {}
    return _ok(guard.post("/v1/lifecycle/renew", json=user_signed(dev, _cmd("renew", clock, **kw))))


def revoke(guard: httpx.Client, reason: str, dev: UserDevice | None = None,
           r: OfflineShare | None = None, clock=time.time) -> dict:
    cmd = _cmd("revoke", clock, reason=reason)
    body = user_signed(dev, cmd) if dev else r_signed(r, cmd)
    return _ok(guard.post("/v1/lifecycle/revoke", json=body))


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("op", choices=["refresh", "rotate-agent", "recover-device", "renew", "revoke"])
    p.add_argument("--guard", default="https://127.0.0.1:8110")
    p.add_argument("--tls", default="keys/tls")
    p.add_argument("--agent-sidecar", default="http://127.0.0.1:8201")
    p.add_argument("--keys", default="keys")
    p.add_argument("--new-key", help="hex file for the new device key (recover-device)")
    p.add_argument("--reason", default="")
    a = p.parse_args()
    keys = Path(a.keys)
    g = tls_client(a.guard, a.tls, "courier", timeout=30)
    r = OfflineShare(keys / "offline/key_package_R.json", keys / "offline/pubkey_package.json")
    if a.op == "refresh":
        out = refresh(g, UserDevice.load(keys / "user_device/ku_sk.hex"),
                      SidecarClient(a.agent_sidecar), r)
    elif a.op == "rotate-agent":
        out = rotate_agent(g, UserDevice.load(keys / "user_device/ku_sk.hex"),
                           SidecarClient(a.agent_sidecar), r)
    elif a.op == "renew":
        out = renew(g, UserDevice.load(keys / "user_device/ku_sk.hex"))
    elif a.op == "recover-device":
        out = recover_device(g, r, UserDevice.load(a.new_key))
    else:
        out = revoke(g, a.reason, dev=UserDevice.load(keys / "user_device/ku_sk.hex"))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
