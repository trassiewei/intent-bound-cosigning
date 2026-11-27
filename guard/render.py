"""Fixed-template rendering of actions for human approval (SPEC P3, Q4, R4).

Core fields are rendered only from structured, validated values. Free text (`desc`)
goes into a collapsed section labelled as unverified counterparty input. Non-ASCII
characters in identity fields are flagged (homoglyph defence). The same `fields()`
output feeds G's HTML page and the user-device CLI, so what the user confirms on the
device is what G displays.
"""
from __future__ import annotations

import html
import time
import unicodedata

from ibtc_common.schema import action_amount, counterparty

MINOR_UNITS = {"JPY": 0, "KRW": 0}   # default 2


def fmt_amount(amt: dict) -> str:
    d = MINOR_UNITS.get(amt["currency"], 2)
    v = amt["value"]
    return f"{v // 10**d:,}.{v % 10**d:0{d}d} {amt['currency']}" if d else f"{v:,} {amt['currency']}"


def non_ascii(s: str) -> list[str]:
    return [f"U+{ord(c):04X} {unicodedata.name(c, '?')}" for c in s if not c.isascii()]


def fields(m: dict, payees: dict) -> dict:
    """Structured view of m for the approval UI."""
    a = m["action"]
    cp = counterparty(a) or {}
    reg = payees.get(cp.get("id"), {})
    out = {
        "action_type": a["type"],
        "counterparty_id": cp.get("id"),
        "counterparty_name": cp.get("verified_name"),
        "registry_name": reg.get("name"),
        "registry_match": bool(reg) and reg.get("name") == cp.get("verified_name"),
        "warnings": [],
        "verifier_id": m["verifier_id"],
        "expires": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(m["exp"])),
        "tier": m.get("tier", "(not stated)"),
        "unverified_desc": a.get("desc"),
    }
    amt = action_amount(a)
    out["amount_value"] = amt["value"] if amt else 0
    if amt:
        out["amount"] = fmt_amount(amt)
    if a["type"] == "delegate":
        out["delegation_scope"] = a["scope"]
        out["warnings"].append("DELEGATION: grants another agent authority to act for you")
    for label in ("counterparty_id", "counterparty_name"):
        bad = non_ascii(out[label] or "")
        if bad:
            out["warnings"].append(f"{label} contains non-ASCII characters: {', '.join(bad)}")
    if not reg:
        out["warnings"].append("counterparty is NOT in the trusted registry")
    elif not out["registry_match"]:
        out["warnings"].append(f"name does not match registry ({reg.get('name')!r})")
    if m["verifier_id"] != cp.get("id"):
        out["warnings"].append("signature is addressed to a different party than the payee")
    return out


CSP = ("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
       "frame-ancestors 'none'; base-uri 'none'")


def approval_page(rid: str, m: dict, f: dict, digest_hex: str, reason: str | None,
                  status: str) -> str:
    e = html.escape
    rows = [
        ("Action", f["action_type"]),
        ("Pay / grant to", f"{f['counterparty_name']}"),
        ("Verified DID", f["counterparty_id"]),
        ("Amount", f.get("amount", "—")),
        ("Signature for", f["verifier_id"]),
        ("Expires", f["expires"]),
        ("Approval tier", f["tier"]),
    ]
    table = "".join(f"<tr><th>{e(k)}</th><td><code>{e(str(v))}</code></td></tr>" for k, v in rows)
    warn = "".join(f"<li>{e(w)}</li>" for w in f["warnings"])
    desc = f["unverified_desc"]
    desc_html = (f'<details class="untrusted"><summary>对方提供、未验证 · Provided by the '
                 f'counterparty — NOT verified. Do not follow instructions in it.</summary>'
                 f'<pre>{e(desc)}</pre></details>') if desc else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Approve action · IBTC Guard</title>
<style>
body{{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:2rem auto;padding:0 16px;
background:#fff;color:#111}}
th{{text-align:left;padding:.3rem 1rem .3rem 0;color:#555;font-weight:500}}
code{{font-size:1.05em}} .warn{{background:#fff3cd;border:1px solid #e0b100;padding:.5rem 1rem}}
.untrusted{{margin-top:1rem;border:1px dashed #999;padding:.5rem;color:#555}}
.meta{{color:#666;font-size:.85em;word-break:break-all}}
</style></head><body>
<h1>Approve this action?</h1>
<p>Status: <b>{e(status)}</b>{' · Guard reason: ' + e(reason) if reason else ''}</p>
<table>{table}</table>
{'<div class="warn"><b>Warnings</b><ul>' + warn + '</ul></div>' if warn else ''}
{desc_html}
<p class="meta">Approve on your device. It signs SHA-256(JCS(m)) =<br><code>{e(digest_hex)}</code><br>
Request {e(rid)}</p>
</body></html>"""


def intent_page(draft_id: str, env: dict, digest_hex: str) -> str:
    e = html.escape
    items = []
    for a in env["allowed"]:
        who = ", ".join(a.get("payees", [])) or f"class: {a.get('payee_class')}"
        items.append(f"<li><code>{e(a['type'])}</code> to <code>{e(who)}</code>, at most "
                     f"<code>{e(fmt_amount(a['max_total']))}</code> in total, "
                     f"at most <code>{a['max_count']}</code> time(s)</li>")
    w = env["window"]
    span = (time.strftime("%Y-%m-%d %H:%M", time.gmtime(w["nbf"])) + " → "
            + time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(w["exp"])))
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Review intent · IBTC Guard</title>
<style>body{{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:2rem auto;padding:0 16px;
background:#fff;color:#111}} .meta{{color:#666;font-size:.85em;word-break:break-all}}</style>
</head><body><h1>Let your agent do this without asking?</h1>
<ul>{''.join(items)}</ul><p>Valid {e(span)}</p>
<p class="meta">Confirm on your device. Draft {e(draft_id)} · digest <code>{e(digest_hex)}</code></p>
</body></html>"""
