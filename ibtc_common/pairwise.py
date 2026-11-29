"""Pairwise agent identities: one FROST sharing, one unlinkable identity per counterparty.

For counterparty c, G draws a secret random line g_c(z) = t_c + a_c·z. Share i moves to
s_i + g_c(i); the shares still interpolate at 0 to x + t_c, so the quorum signs under

    Y_c = Y + t_c·B          with verifying shares  V_i + g_c(i)·B

with no new key generation. Each counterparty sees a different did:web identity, key,
verifying shares and transparency log. Because (t_c, a_c) are uniform, the published tuple
(Y_c, V_A', V_G', V_R') is a uniformly random consistent tuple, independent of Y and of
every other identity: unlinkability is information-theoretic for the published keys.

A common offset (every share + t_c) would NOT do: V_i' - Y_c = V_i - Y would then be the
same for every identity of one user, linking them all. On dispute (or when the user wants to prove "this account is mine"),
disclosing t_c proves Y_c - Y = t_c·B, so whoever can sign under Y_c is exactly the
quorum that controls Y: signatures under Y_c are attributable to Y.

Lifecycle is shared by construction: refreshing or repairing the base shares refreshes
or repairs every derived identity, and revoking Y retires them all. Each Y_c can also be
revoked alone.

Ed25519 hashes the public key into the challenge (H(R, A, m)), which is what makes
Schnorr signatures under additively related keys safe to use side by side (related-key
security of key-prefixed Schnorr).

DID layout (path-based did:web on the guard operator's host):
    root       did:web:<host>                  (or did:web:<host>:u:<id> when multi-user)
    pairwise   did:web:<host>:p:<label>,       label = first 24 hex of H(Y_c)
The host is shared by every user of the guard operator, so it is the anonymity set; in
the single-user demo it identifies the operator only.
"""
from __future__ import annotations

import secrets

from nacl.bindings import (
    crypto_core_ed25519_add,
    crypto_core_ed25519_is_valid_point,
    crypto_core_ed25519_scalar_add,
    crypto_core_ed25519_scalar_mul,
    crypto_core_ed25519_scalar_reduce,
    crypto_core_ed25519_sub,
    crypto_scalarmult_ed25519_base_noclamp,
)
from nacl.exceptions import RuntimeError as NaclRuntimeError

from .messages import key_id

LINK = "ibtc-link/1"
LABEL_HEX = 24


def new_tweak() -> bytes:
    """A uniformly random, non-zero scalar (32 bytes little-endian, canonical)."""
    while True:
        t = crypto_core_ed25519_scalar_reduce(secrets.token_bytes(64))
        if any(t):
            return t


def shift(point: bytes, t: bytes) -> bytes:
    """point + t·B."""
    return crypto_core_ed25519_add(point, crypto_scalarmult_ed25519_base_noclamp(t))


PARTY_INDEX = {"A": 1, "G": 2, "R": 3}


def offset(t: bytes, a: bytes, party: str) -> bytes:
    """g(i) = t + a·i for the party's FROST index i."""
    i = PARTY_INDEX[party].to_bytes(32, "little")
    return crypto_core_ed25519_scalar_add(t, crypto_core_ed25519_scalar_mul(a, i))


def derive_shares(shares: dict[str, bytes], t: bytes, a: bytes) -> dict[str, bytes]:
    """Verifying shares of the derived identity: V_i + g(i)·B (a sharing of Y_c)."""
    return {k: shift(v, offset(t, a, k)) for k, v in shares.items()}


def label_of(y_c: bytes) -> str:
    return key_id(y_c)[:LABEL_HEX]


def pairwise_did(root_did: str, y_c: bytes) -> str:
    host = root_did.split(":")[2]   # did:web:<host>[:path...] -> pairwise lives on <host>
    return f"did:web:{host}:p:{label_of(y_c)}"


def link_statement(root_did: str, y: bytes, y_c: bytes, t: bytes) -> dict:
    return {"ctx": LINK, "root": {"did": root_did, "y": y.hex()},
            "pairwise": {"did": pairwise_did(root_did, y_c), "y": y_c.hex()}, "t": t.hex()}


def verify_link(stmt: dict, root_y: bytes | None = None) -> bool:
    """Y_c - Y = t·B, and the pairwise DID is the one derived from Y_c. If `root_y` is
    given (taken from the root did:web document), the statement must be about it."""
    try:
        if stmt.get("ctx") != LINK:
            return False
        y, y_c = bytes.fromhex(stmt["root"]["y"]), bytes.fromhex(stmt["pairwise"]["y"])
        t = bytes.fromhex(stmt["t"])
        if len(t) != 32 or crypto_core_ed25519_scalar_reduce(t + bytes(32)) != t or not any(t):
            return False
        if not (crypto_core_ed25519_is_valid_point(y) and crypto_core_ed25519_is_valid_point(y_c)):
            return False
        if root_y is not None and y != root_y:
            return False
        return (crypto_core_ed25519_sub(y_c, y) == crypto_scalarmult_ed25519_base_noclamp(t)
                and stmt["pairwise"]["did"] == pairwise_did(stmt["root"]["did"], y_c))
    except (KeyError, TypeError, ValueError, AttributeError, NaclRuntimeError):
        return False

