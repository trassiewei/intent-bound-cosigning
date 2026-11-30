"""Arbiter: decide a dispute from a disclosed bundle, trusting neither G nor the merchant.

Verdicts:
  authorized_by_intent  G reserved it against an envelope the user signed with K_U, and
                        the action fits that envelope entry
  approved_by_user      the user's device signed SHA-256(JCS(m)) for this exact action
  unauthorized          the identity signed it, but nothing the user signed covers it
  invalid_evidence      the bundle does not check out (tampered, wrong checkpoint, ...)

A signature made under a pairwise identity Y_c is attributed to the root identity Y by the
registration record in the bundle: Y_c - Y = t·B (ibtc_common.pairwise.verify_link).
"""
from __future__ import annotations

import base64
import hashlib

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from guard.policy import envelope_digest
from ibtc_common.merkle import entry_hash, verify_inclusion
from ibtc_common.messages import approval_digest, key_id, signing_bytes
from ibtc_common.pairwise import link_statement, verify_link


def _sig_ok(pub: bytes, msg: bytes, sig_b64: str) -> bool:
    try:
        VerifyKey(pub).verify(msg, base64.b64decode(sig_b64))
        return True
    except (BadSignatureError, ValueError, TypeError):
        return False


def judge(bundle: dict, m: dict, checkpoint: dict, root: tuple[str, bytes] | None = None,
          device: bytes | None = None, registry: dict | None = None) -> tuple[str, str]:
    """`checkpoint` is what the arbiter obtained independently (from the DID document);
    `root` = (root DID, Y) from that same document, needed for pairwise signatures."""
    cp = bundle.get("checkpoint", {})
    if (cp.get("size"), cp.get("root")) != (checkpoint.get("size"), checkpoint.get("root")):
        return "invalid_evidence", "checkpoint mismatch"
    events = []
    for rec in bundle.get("records", []):
        e, inc = rec["entry"], rec["inclusion"]
        if entry_hash(e) != e.get("h") or inc["root"] != cp["root"] or inc["size"] != cp["size"]:
            return "invalid_evidence", "record hash"
        if not verify_inclusion(e["h"], inc["index"], inc["size"], inc["path"], cp["root"]):
            return "invalid_evidence", "inclusion proof"
        events.append((e["seq"], e["event"]))
    events.sort(key=lambda x: x[0])
    msg_h = hashlib.sha256(signing_bytes(m)).hexdigest()
    signed = [(s, e) for s, e in events if e.get("t") == "signed" and e.get("msg_h") == msg_h]
    if not signed:
        return "invalid_evidence", "no co-signing record for this message"
    s_seq, s_ev = signed[-1]
    via = ""
    if s_ev.get("pid"):
        regs = [e for s, e in events if e.get("t") == "pseudonym"
                and e.get("pid") == s_ev["pid"] and s < s_seq]
        if root is None or not regs:
            return "invalid_evidence", "pairwise signature without its registration record"
        r = regs[-1]
        try:
            stmt = link_statement(root[0], root[1], bytes.fromhex(r["y"]),
                                  bytes.fromhex(r["tweak"]))
        except (KeyError, ValueError, TypeError):
            return "invalid_evidence", "bad registration record"
        if not verify_link(stmt, root[1]) or m.get("key_id") != key_id(bytes.fromhex(r["y"])):
            return "invalid_evidence", "pairwise identity does not derive from the root"
        via = f" (signed as pairwise {stmt['pairwise']['did']}, linked to {root[0]})"
    elif root is not None and m.get("key_id") != key_id(root[1]):
        return "invalid_evidence", "message key is not the root identity"
    keys = [(s, bytes.fromhex(e["pubkey"])) for s, e in events
            if e.get("t") in ("device", "device_rotated") and s < s_seq]
    if not keys:
        return "invalid_evidence", "no user-device key on record"
    ku = keys[-1][1]
    # A malicious G could log a device key of its own; the user (the claimant) can pin
    # theirs, and then nothing G logged can authorise on the user's behalf.
    if device is not None and ku != device:
        return "invalid_evidence", "device key on record is not the user's"
    for _, e in events:
        if e.get("t") == "human_approved" and e.get("rid") == s_ev["rid"] \
                and e.get("msg_h") == msg_h:
            if _sig_ok(ku, approval_digest(m), e.get("device_sig", "")):
                return "approved_by_user", "user-device signature over this exact action" + via
            return "invalid_evidence", "bad device approval signature"
    for _, e in events:
        if e.get("t") == "reserve" and e.get("rid") == s_ev["rid"] and e.get("msg_h") == msg_h:
            intents = [x for _, x in events
                       if x.get("t") == "intent" and x.get("intent_id") == e["intent_id"]]
            if not intents:
                return "invalid_evidence", "intent record missing"
            it = intents[-1]
            env = {"intent_id": it["intent_id"], "allowed": it["allowed"],
                   "window": it["window"]}
            if not _sig_ok(ku, envelope_digest(env), it.get("user_sig", "")):
                return "unauthorized", "envelope not signed by the user's device"
            a, entry = m["action"], it["allowed"][e["idx"]]
            cp_ = a.get("payee") or a.get("merchant") or {}
            # A class-based entry can only be checked against the payee registry the user
            # relies on; without it the arbiter cannot say the user authorised this payee.
            if "payee_class" in entry and (registry is None or registry.get(
                    cp_.get("id"), {}).get("class") != entry["payee_class"]):
                return "unauthorized", "payee class not established for this payee"
            fits = (a["type"] == entry["type"]
                    and a["amount"]["currency"] == entry["max_total"]["currency"]
                    and a["amount"]["value"] <= entry["max_total"]["value"]
                    and ("payees" not in entry or cp_.get("id") in entry["payees"])
                    and it["window"]["nbf"] <= m["iat"] < it["window"]["exp"])
            if fits:
                return "authorized_by_intent", f"within intent {it['intent_id']}" + via
            return "unauthorized", "action outside the signed envelope"
    return "unauthorized", "no user authorisation on record for this signature"
