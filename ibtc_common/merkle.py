"""RFC 6962-style Merkle tree over audit-log entry hashes (shared by G, V and arbiters)."""
from __future__ import annotations

import hashlib

from .jcs import jcs


def _hash(entry: dict) -> str:
    return hashlib.sha256(jcs(entry)).hexdigest()


def _leaf(h_hex: str) -> bytes:
    return hashlib.sha256(b"\x00" + bytes.fromhex(h_hex)).digest()


def _node(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + a + b).digest()


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    k = 1 << ((len(leaves) - 1).bit_length() - 1)      # largest power of two < n
    return _node(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def merkle_path(leaves: list[bytes], i: int) -> list[str]:
    """RFC 6962 audit path for leaf i (hex, bottom-up)."""
    if len(leaves) <= 1:
        return []
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    if i < k:
        return merkle_path(leaves[:k], i) + [merkle_root(leaves[k:]).hex()]
    return merkle_path(leaves[k:], i - k) + [merkle_root(leaves[:k]).hex()]


def verify_inclusion(entry_h: str, index: int, size: int, path: list[str], root: str) -> bool:
    """Recompute the root from a leaf and its RFC 6962 audit path (RFC 9162 §2.1.3.2)."""
    if index >= size:
        return False
    fn, sn, r = index, size - 1, _leaf(entry_h)
    for p in path:
        p = bytes.fromhex(p)
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = _node(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r.hex() == root


def entry_hash(rec: dict) -> str:
    return _hash({k: v for k, v in rec.items() if k != "h"})


def consistency_proof(leaves: list[bytes], m: int) -> list[str]:
    """RFC 6962 §2.1.2 PROOF(m, D[n]): that the first m leaves are a prefix of D[n]."""
    def sub(m: int, d: list[bytes], complete: bool) -> list[bytes]:
        n = len(d)
        if m == n:
            return [] if complete else [merkle_root(d)]
        k = 1 << ((n - 1).bit_length() - 1)
        if m <= k:
            return sub(m, d[:k], complete) + [merkle_root(d[k:])]
        return sub(m - k, d[k:], False) + [merkle_root(d[:k])]
    if not 0 < m <= len(leaves):
        return []
    return [h.hex() for h in sub(m, leaves, True)]


def verify_consistency(first: int, second: int, first_root: str, second_root: str,
                       proof: list[str]) -> bool:
    """RFC 9162 §2.1.4.2: the tree of size `second` extends the tree of size `first`."""
    if first == 0:
        return True          # every tree extends the empty tree
    if first > second:
        return False
    if first == second:
        return not proof and first_root == second_root
    path = [bytes.fromhex(p) for p in proof]
    if first & (first - 1) == 0:          # exact power of two: start from the old root
        path = [bytes.fromhex(first_root)] + path
    if not path:
        return False
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = _node(c, fr), _node(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = _node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr.hex() == first_root and sr.hex() == second_root
