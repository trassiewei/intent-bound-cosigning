"""Signed log checkpoints, bound to the identity Y without Y ever signing.

G signs each published checkpoint {did, size, root} with its FROST share s_G (a share-bound
proof, verifiable under the public verifying share V_G). The DID document publishes all
three verifying shares; anyone can check they belong to Y by Lagrange interpolation at 0
(ids A=1, G=2, R=3):  Y = 2·V_A − V_G  and  2·Y = 3·V_A − V_R.

So a checkpoint is a statement G cannot later deny. Two signed checkpoints that no valid
RFC 6962 consistency proof connects (e.g. same size, different roots) are transferable
evidence that G showed different histories to different parties (a fork).
"""
from __future__ import annotations

import base64
import binascii
import hashlib

from nacl.bindings import crypto_core_ed25519_add, crypto_core_ed25519_sub
from nacl.exceptions import BadSignatureError
from nacl.exceptions import RuntimeError as NaclRuntimeError
from nacl.signing import VerifyKey

from .chanauth import role_proof_message
from .didweb import _unb64u
from .jcs import jcs


def checkpoint_message(did: str, size: int, root: str) -> bytes:
    digest = hashlib.sha256(jcs({"did": did, "size": size, "root": root})).digest()
    return role_proof_message("checkpoint", digest)


def shares_bind_to(shares: dict[str, bytes], y: bytes) -> bool:
    """The published verifying shares are a 2-of-3 sharing of Y."""
    try:
        a, g, r = shares["A"], shares["G"], shares["R"]
        two_a = crypto_core_ed25519_add(a, a)
        ok_g = crypto_core_ed25519_sub(two_a, g) == y
        ok_r = crypto_core_ed25519_sub(crypto_core_ed25519_add(two_a, a), r) == \
            crypto_core_ed25519_add(y, y)
        return ok_g and ok_r
    except (KeyError, TypeError, ValueError, NaclRuntimeError):
        return False


def publish_shares(shares: dict[str, bytes]) -> dict[str, str]:
    return {k: shares[k].hex() for k in ("A", "G", "R") if k in shares}


def verified_checkpoint(doc: dict, did: str) -> dict | None:
    """Return {size, root, sig, shares} if the document's checkpoint is signed by the guard
    share of the document's own identity key; else None."""
    try:
        ib = doc["ibtc"]
        cp = ib["checkpoint"]
        shares = {k: bytes.fromhex(v) for k, v in ib["shares"].items()}
        vm = doc["verificationMethod"][0]["publicKeyJwk"]["x"]
        y = _unb64u(vm)
        if not shares_bind_to(shares, y):
            return None
        VerifyKey(shares["G"]).verify(checkpoint_message(did, cp["size"], cp["root"]),
                                      base64.b64decode(cp["sig"], validate=True))
        return {"size": cp["size"], "root": cp["root"], "sig": cp["sig"],
                "shares": ib["shares"]}
    except (KeyError, IndexError, TypeError, ValueError, binascii.Error, BadSignatureError):
        return None


def is_fork(a: dict, b: dict, did: str, y: bytes) -> bool:
    """Self-contained fork evidence a third party can check: two checkpoints of the same
    size, both validly signed by a guard share of Y, with different roots."""
    def signed(cp: dict) -> bool:
        try:
            shares = {k: bytes.fromhex(v) for k, v in cp["shares"].items()}
            VerifyKey(shares["G"]).verify(checkpoint_message(did, cp["size"], cp["root"]),
                                          base64.b64decode(cp["sig"], validate=True))
            return shares_bind_to(shares, y)
        except (KeyError, TypeError, ValueError, binascii.Error, BadSignatureError):
            return False
    return a["size"] == b["size"] and a["root"] != b["root"] and signed(a) and signed(b)
