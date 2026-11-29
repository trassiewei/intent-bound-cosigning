"""Privacy by default, accountability on dispute.

Merchants and verifiers never see the user's intent. When a payment is disputed, the user
authorises G to disclose the records for that ONE signature: the co-signing record, the
reason G co-signed (an intent reservation or the user's device approval), the intent
envelope with the user's own signature, and the user-device key registration — each with
a Merkle inclusion proof against a published checkpoint. An arbiter checks it all without
trusting G's word and without learning any other transaction.
"""
from __future__ import annotations

from .audit import AuditLog


def dispute_bundle(audit: AuditLog, msg_h: str) -> dict | None:
    ev = [e["event"] for e in audit.entries]
    signed = [i for i, e in enumerate(ev) if e.get("t") == "signed" and e.get("msg_h") == msg_h]
    if not signed:
        return None
    i_signed = signed[-1]
    rid = ev[i_signed]["rid"]
    picks = [i_signed]
    reason = [i for i, e in enumerate(ev[:i_signed])
              if e.get("rid") == rid and e.get("t") in ("reserve", "human_approved")]
    picks += reason
    for i in reason:
        if ev[i]["t"] == "reserve":
            picks += [j for j, e in enumerate(ev[:i])
                      if e.get("t") == "intent" and e.get("intent_id") == ev[i]["intent_id"]]
    # a pairwise signature: the registration that links its identity Y_c to Y
    pid = ev[i_signed].get("pid")
    if pid:
        picks += [j for j, e in enumerate(ev[:i_signed])
                  if e.get("t") == "pseudonym" and e.get("pid") == pid]
    # every user-device key that was valid up to the signature
    picks += [j for j, e in enumerate(ev[:i_signed])
              if e.get("t") in ("device", "device_rotated")]
    size = len(audit.entries)
    return {"checkpoint": audit.checkpoint(),
            "records": [{"entry": audit.entries[i], "inclusion": audit.inclusion(i, size)}
                        for i in sorted(set(picks))]}
