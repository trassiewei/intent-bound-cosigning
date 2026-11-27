"""Action schemas shared by G and V (SPEC R9: same schema on both sides).

Hand-written validators: exact field sets, typed values, no unknown fields.
"""
from __future__ import annotations

import re
from typing import Any

DID_RE = re.compile(r"^did:web:[A-Za-z0-9.%\-]+(:[A-Za-z0-9.%\-_]+)*$")
CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
MAX_STR = 512


class SchemaError(ValueError):
    pass


def _str(v: Any, name: str, max_len: int = MAX_STR) -> str:
    if not isinstance(v, str) or not v or len(v) > max_len:
        raise SchemaError(f"{name}: expected non-empty string")
    return v


def _int(v: Any, name: str, lo: int = 0) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or v < lo:
        raise SchemaError(f"{name}: expected integer >= {lo}")
    return v


def _obj(v: Any, name: str, required: set[str], optional: set[str] = frozenset()) -> dict:
    if not isinstance(v, dict):
        raise SchemaError(f"{name}: expected object")
    keys = set(v)
    if not required <= keys:
        raise SchemaError(f"{name}: missing {sorted(required - keys)}")
    if keys - required - optional:
        raise SchemaError(f"{name}: unknown fields {sorted(keys - required - optional)}")
    return v


def did(v: Any, name: str) -> str:
    _str(v, name)
    if not DID_RE.match(v):
        raise SchemaError(f"{name}: not a did:web identifier")
    return v


def amount(v: Any, name: str = "amount") -> dict:
    _obj(v, name, {"value", "currency"})
    _int(v["value"], f"{name}.value", lo=1)
    if not isinstance(v["currency"], str) or not CURRENCY_RE.match(v["currency"]):
        raise SchemaError(f"{name}.currency: expected ISO 4217 code")
    return v


def party(v: Any, name: str) -> dict:
    _obj(v, name, {"id", "verified_name"})
    did(v["id"], f"{name}.id")
    _str(v["verified_name"], f"{name}.verified_name", 128)
    return v


def _payment(a: dict) -> None:
    _obj(a, "action", {"schema", "type", "payee", "amount", "ref"}, {"desc"})
    party(a["payee"], "payee")
    amount(a["amount"])
    _str(a["ref"], "ref", 128)
    if "desc" in a:
        _str(a["desc"], "desc")


def _booking(a: dict) -> None:
    _obj(a, "action", {"schema", "type", "merchant", "item", "amount", "ref"}, {"desc"})
    party(a["merchant"], "merchant")
    _str(a["item"], "item", 128)
    amount(a["amount"])
    _str(a["ref"], "ref", 128)
    if "desc" in a:
        _str(a["desc"], "desc")


def _delegate(a: dict) -> None:
    _obj(a, "action", {"schema", "type", "delegatee", "scope", "exp"}, {"desc"})
    party(a["delegatee"], "delegatee")
    _obj(a["scope"], "scope", {"allowed"})
    if not isinstance(a["scope"]["allowed"], list) or not a["scope"]["allowed"]:
        raise SchemaError("scope.allowed: expected non-empty list")
    _int(a["exp"], "exp", lo=1)
    if "desc" in a:
        _str(a["desc"], "desc")


# schema id -> (type, validator). G only accepts these (policy step 1).
ACTION_SCHEMAS = {
    "ibtc/payment@1": ("payment", _payment),
    "ibtc/booking@1": ("booking", _booking),
    "ibtc/delegate@1": ("delegate", _delegate),
}


class UnknownSchema(SchemaError):
    pass


def validate_action(a: Any) -> dict:
    if not isinstance(a, dict):
        raise SchemaError("action: expected object")
    entry = ACTION_SCHEMAS.get(a.get("schema"))
    if entry is None:
        raise UnknownSchema(f"unknown schema {a.get('schema')!r}")
    typ, fn = entry
    if a.get("type") != typ:
        raise SchemaError(f"type {a.get('type')!r} does not match schema")
    fn(a)
    return a


def counterparty(a: dict) -> dict | None:
    """The party that receives value / authority in this action."""
    return a.get("payee") or a.get("merchant") or a.get("delegatee")


def action_amount(a: dict) -> dict | None:
    return a.get("amount")


TIERS = {"auto", "human"}
MAX_TTL = 300


def validate_message(m: Any, *, with_sig: bool) -> dict:
    """Validate the Signed Message envelope (SPEC 「数据格式」)."""
    req = {"v", "key_id", "verifier_id", "nonce", "iat", "exp", "action"}
    if with_sig:
        req = req | {"sig"}
    _obj(m, "message", req, {"tier"})
    if m["v"] != 1:
        raise SchemaError("v: unsupported version")
    _str(m["key_id"], "key_id", 128)
    did(m["verifier_id"], "verifier_id")
    _str(m["nonce"], "nonce", 128)
    _int(m["iat"], "iat", 1)
    _int(m["exp"], "exp", 1)
    if not 0 < m["exp"] - m["iat"] <= MAX_TTL:
        raise SchemaError("exp: must be within (iat, iat+300]")
    if "tier" in m and m["tier"] not in TIERS:
        raise SchemaError("tier: must be auto or human")
    if with_sig:
        _str(m["sig"], "sig", 128)
    validate_action(m["action"])
    return m
