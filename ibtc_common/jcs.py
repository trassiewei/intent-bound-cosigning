"""Strict JSON parsing + JCS (RFC 8785) for the restricted IBTC JSON profile.

Profile (SPEC 「已定决策」/「规范化规则」): objects with ASCII keys, arrays,
integers (|n| <= 2**53-1) and NFC-normalised strings only. Floats, booleans,
null, duplicate keys and non-UTF-8 input are rejected. Under this profile
`json.dumps(sort_keys=True, separators=(',', ':'), ensure_ascii=False)`
coincides with RFC 8785.
"""
from __future__ import annotations

import hashlib
import json
import unicodedata
from typing import Any

MAX_INT = 2**53 - 1


class CanonError(ValueError):
    """Input is outside the IBTC JSON profile."""


def _no_dups(pairs: list[tuple[str, Any]]) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise CanonError(f"duplicate key: {k!r}")
        out[k] = v
    return out


def _reject_float(s: str):
    raise CanonError(f"float not allowed: {s}")


def _reject_constant(s: str):
    raise CanonError(f"constant not allowed: {s}")


def check(obj: Any, path: str = "$") -> None:
    """Raise CanonError unless obj is inside the profile."""
    if isinstance(obj, bool) or obj is None:
        raise CanonError(f"{path}: booleans/null not allowed")
    if isinstance(obj, int):
        if abs(obj) > MAX_INT:
            raise CanonError(f"{path}: integer out of range")
    elif isinstance(obj, str):
        if unicodedata.normalize("NFC", obj) != obj:
            raise CanonError(f"{path}: string not NFC-normalised")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            check(v, f"{path}[{i}]")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str) or not k.isascii():
                raise CanonError(f"{path}: non-ASCII or non-string key {k!r}")
            check(v, f"{path}.{k}")
    else:
        raise CanonError(f"{path}: type {type(obj).__name__} not allowed")


def parse(data: bytes | str) -> Any:
    """Strictly parse JSON within the profile."""
    if isinstance(data, bytes):
        try:
            data = data.decode("utf-8")
        except UnicodeDecodeError as e:
            raise CanonError("not UTF-8") from e
    try:
        obj = json.loads(data, object_pairs_hook=_no_dups,
                         parse_float=_reject_float, parse_constant=_reject_constant)
    except json.JSONDecodeError as e:
        raise CanonError(f"bad JSON: {e.msg}") from e
    check(obj)
    return obj


def jcs(obj: Any) -> bytes:
    check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def nfc(obj: Any) -> Any:
    """Return a copy with every string NFC-normalised (used by A before assembling m)."""
    if isinstance(obj, str):
        return unicodedata.normalize("NFC", obj)
    if isinstance(obj, list):
        return [nfc(v) for v in obj]
    if isinstance(obj, dict):
        return {k: nfc(v) for k, v in obj.items()}
    return obj


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()
