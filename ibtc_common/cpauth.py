"""Counterparty authentication: the agent side of mutual agent-to-agent authentication.

Verifiers authenticate the user's agent by its signature under Y. In the other direction,
every NLIP reply a counterparty sends (offer, order result) carries a proof signed with
the key in the counterparty's own did:web document (`authentication` relation):

    proof = {did, kid, challenge, subformat, body_h, sig}
    sig   = Ed25519_sk(SHA-256(JCS({"ctx": "ibtc-cp/1", did, kid, challenge, subformat,
                                     body_h})))

`challenge` is a fresh value the agent put in its request, so replies cannot be replayed
or pre-computed, and `body_h` binds the structured content (the offer's action, or the
order result incl. the hash of the signed action it confirms). The agent resolves the key
from the DID it expects to be talking to, never from the reply. A signed order result is
non-repudiable evidence from the merchant (usable in a dispute).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import secrets

import httpx
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from .didweb import DidWebResolver, keys_from_document
from .jcs import CanonError, jcs
from .messages import key_id

CTX = "ibtc-cp/1"
PROOF = "ibtc-counterparty-proof/1"
CHALLENGE = "ibtc-challenge/1"


def new_challenge() -> str:
    return secrets.token_hex(16)


def _digest(proof: dict) -> bytes:
    body = {k: proof[k] for k in ("did", "kid", "challenge", "subformat", "body_h")}
    return hashlib.sha256(jcs({"ctx": CTX, **body})).digest()


def sign_reply(sk: SigningKey, did: str, challenge: str, subformat: str, body: dict) -> dict:
    proof = {"did": did, "kid": key_id(sk.verify_key.encode()), "challenge": challenge,
             "subformat": subformat, "body_h": hashlib.sha256(jcs(body)).hexdigest()}
    proof["sig"] = base64.b64encode(sk.sign(_digest(proof)).signature).decode()
    return proof


def verify_reply(proof: dict | None, body: dict | None, subformat: str, expected_did: str,
                 challenge: str, resolver: DidWebResolver) -> str | None:
    """None if `body` was sent by `expected_did` in reply to `challenge`; else an error code."""
    if not isinstance(proof, dict) or not isinstance(body, dict):
        return "cp_missing_proof"
    if proof.get("did") != expected_did:
        return "cp_wrong_did"
    if proof.get("challenge") != challenge or proof.get("subformat") != subformat:
        return "cp_stale_challenge"
    try:
        if proof.get("body_h") != hashlib.sha256(jcs(body)).hexdigest():
            return "cp_body_mismatch"
        keys = keys_from_document(resolver.resolve(expected_did), expected_did,
                                  relation="authentication")
        pk = keys.get(proof.get("kid"))
        if pk is None:
            return "cp_unknown_key"
        VerifyKey(pk).verify(_digest(proof), base64.b64decode(proof["sig"], validate=True))
    except BadSignatureError:
        return "cp_bad_sig"
    except (CanonError, httpx.HTTPError, ValueError, KeyError, TypeError, binascii.Error):
        return "cp_unresolvable"
    return None
