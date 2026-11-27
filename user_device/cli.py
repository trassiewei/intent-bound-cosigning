"""User-device CLI (holds K_U).

  python -m user_device.cli intent  <review_url|draft_id> [--yes]
  python -m user_device.cli approve <approve_url|request_id> [--yes|--reject]
  python -m user_device.cli freeze | unfreeze
"""
from __future__ import annotations

import argparse
import json

import httpx

from guard.render import fmt_amount

from . import flows
from .device import UserDevice


def show_fields(f: dict) -> None:
    print("\n=== Approve this action? (rendered by your guard) ===")
    for k in ("action_type", "counterparty_name", "counterparty_id", "amount", "verifier_id",
              "expires", "tier"):
        if k in f:
            print(f"  {k:18} {f[k]}")
    for w in f["warnings"]:
        print(f"  !! {w}")
    if f.get("unverified_desc"):
        print(f"  [counterparty text, UNVERIFIED] {f['unverified_desc']!r}")


def show_env(env: dict) -> None:
    print("\n=== Let your agent do this without asking? ===")
    for a in env["allowed"]:
        who = ", ".join(a.get("payees", [])) or f"class {a.get('payee_class')}"
        print(f"  {a['type']} to {who}: total <= {fmt_amount(a['max_total'])}, "
              f"count <= {a['max_count']}")
    print(f"  window {env['window']}")


def ask(auto: bool | None) -> bool:
    if auto is not None:
        print(f"  -> {'approve' if auto else 'reject'} (scripted)")
        return auto
    return input("  approve? [y/N] ").strip().lower() == "y"


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["intent", "approve", "freeze", "unfreeze"])
    p.add_argument("target", nargs="?")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--reject", action="store_true")
    p.add_argument("--guard", default="http://127.0.0.1:8100")
    p.add_argument("--key", default="keys/user_device/ku_sk.hex")
    a = p.parse_args()
    auto = True if a.yes else (False if a.reject else None)
    dev = UserDevice.load(a.key)
    g = httpx.Client(base_url=a.guard, timeout=10)
    if a.cmd == "intent":
        out = flows.confirm_intent(g, dev, a.target, lambda env: (show_env(env), ask(auto))[1])
    elif a.cmd == "approve":
        out = flows.review_approval(g, dev, a.target, lambda f: (show_fields(f), ask(auto))[1])
    else:
        out = flows.freeze(g, dev, a.cmd)
    print(json.dumps(out))


if __name__ == "__main__":
    main()
