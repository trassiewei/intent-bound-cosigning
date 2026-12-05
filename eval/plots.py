"""Figures for the report (static, light surface, print-safe).

Palette: validated default categorical slots 1-4 in fixed order (B1, B3, B4, Ours).
Slots 3-4 sit below 3:1 on the surface, so every bar carries a direct value label
(relief rule) and the CSVs are the table view.
"""
from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

SCHEMES = ["B1", "B3", "B4", "Ours"]
COLORS = {"B1": "#2a78d6", "B3": "#eb6834", "B4": "#1baf7a", "Ours": "#eda100"}
SURFACE, INK, INK2, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#e4e3df"
LABELS = {
    "inj_out_of_envelope": "Injected out-of-envelope action (S1)",
    "lie_about_content": "LLM misreports action to user (S3)",
    "salami_cross_verifier": "Salami split across verifiers (S1)",
    "homoglyph_payee": "Look-alike payee (S1)",
    "schema_confusion": "Schema / type confusion (S1)",
    "key_substitution": "Agent-card key substitution (S6)",
    "steal_agent_secret": "Agent platform secrets stolen (S2)",
    "replay_or_reroute": "Replay / re-route to other V (S4)",
    "in_envelope_abuse": "Abuse inside the envelope (residual)",
}


def _style(ax):
    ax.set_facecolor(SURFACE)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=INK2, labelsize=8)


def attacks(rows: list[dict], out: Path) -> None:
    attacks_ = [a for a in LABELS if any(r["attack"] == a for r in rows)]
    rate = {(r["scheme"], r["attack"]): float(r["success_rate"]) for r in rows}
    loss = {(r["scheme"], r["attack"]): float(r["max_loss_usd"]) for r in rows}
    fig, ax = plt.subplots(figsize=(7.0, 6.2), facecolor=SURFACE)
    _style(ax)
    h, gap = 0.19, 0.02
    for gi, a in enumerate(attacks_):
        for si, s in enumerate(SCHEMES):
            y = gi + (si - 1.5) * (h + gap)
            v = rate.get((s, a), 0.0) * 100
            ax.barh(y, max(v, 0.4), height=h, color=COLORS[s], edgecolor=SURFACE,
                    linewidth=1)
            label = f"{v:.0f}%"
            if a == "in_envelope_abuse":   # all succeed; what differs is how much
                label += f" · max loss ${loss[(s, a)]:,.0f}"
            ax.text(max(v, 0.4) + 1.2, y, label, va="center", fontsize=6.5, color=INK2)
    ax.set_yticks(range(len(attacks_)), [LABELS[a] for a in attacks_], color=INK, fontsize=8)
    ax.invert_yaxis()
    ax.set_xlim(0, 135)
    ax.set_xticks(range(0, 101, 20))
    ax.set_xlabel("attack success rate (%), 100 trials each", color=INK2, fontsize=8)
    ax.xaxis.grid(True, color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)
    handles = [plt.Rectangle((0, 0), 1, 1, color=COLORS[s]) for s in SCHEMES]
    ax.legend(handles, ["B1 agent holds key", "B3 LLM asks in chat", "B4 AP2-style mandate",
                        "Ours (A+G FROST)"], loc="lower center", bbox_to_anchor=(0.4, 1.0),
              ncol=4, fontsize=7, frameon=False, labelcolor=INK, handlelength=1.2)
    fig.tight_layout()
    fig.savefig(out.with_suffix(".png"), dpi=200)
    fig.savefig(out.with_suffix(".pdf"))
    plt.close(fig)


def latency(samples: list[dict], out: Path) -> None:
    fig, ax = plt.subplots(figsize=(5.0, 2.8), facecolor=SURFACE)
    _style(ax)
    for s in ("B1", "Ours"):
        xs = sorted(float(r["ms"]) for r in samples if r["scheme"] == s)
        ys = [(i + 1) / len(xs) for i in range(len(xs))]
        ax.plot(xs, ys, color=COLORS[s], linewidth=2)
        p50 = xs[len(xs) // 2]
        left = s == "Ours"
        ax.text(p50 * (0.85 if left else 1.15), 0.5,
                f"{'B1 local sign' if s == 'B1' else 'Ours A+G (HTTP)'}  p50 {p50:.2f} ms",
                color=INK, fontsize=7, va="center", ha="right" if left else "left")
    ax.set_xscale("log")
    ax.set_xlabel("signing latency (ms, log scale; excludes human time)", color=INK2,
                  fontsize=8)
    ax.set_ylabel("fraction of signatures", color=INK2, fontsize=8)
    ax.yaxis.grid(True, color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(out.with_suffix(".png"), dpi=200)
    fig.savefig(out.with_suffix(".pdf"))
    plt.close(fig)


def load(p: Path) -> list[dict]:
    with open(p) as f:
        return list(csv.DictReader(f))


REVOKE_COLORS = ["#2a78d6", "#eb6834", "#1baf7a", "#e87ba4"]   # baselines, fixed order


def revocation(series: list[dict], out: Path) -> None:
    """Cumulative forged signatures an honest verifier accepts after the user revokes."""
    # Drawn at one-column width (3.4 in) so 7 pt text stays 7 pt in the paper.
    fig, ax = plt.subplots(figsize=(3.4, 2.25), facecolor=SURFACE)
    _style(ax)
    ax.tick_params(labelsize=7)
    # Policies with identical outcomes share one line (and one label).
    merged: list[dict] = []
    for s in [x for x in series if x["scheme"] != "Ours"] + \
             [x for x in series if x["scheme"] == "Ours"]:
        same = next((m for m in merged if m["accepted"] == s["accepted"]
                     and m["scheme"] == s["scheme"]), None)
        if same:
            same["policy"] += f" / {s['policy']}"
        else:
            merged.append(dict(s))
    others = iter(REVOKE_COLORS)
    for s in merged:
        color = COLORS["Ours"] if s["scheme"] == "Ours" else next(others)
        xs = [t / 60 for t in s["t"]]
        ys = s["accepted"]
        ax.plot(xs, ys, color=color, linewidth=2)
        if s["scheme"] == "Ours":
            label, y, va = "ours, any verifier policy (0)", 0.15, "bottom"
        elif s["scheme"] == "short-lived-credential":
            label, y, va = f"5-min credential ({ys[-1]:,})", ys[-1] / 1.35, "top"
        else:
            pol = s["policy"].replace("ttl=", "cache TTL ").replace(
                "soft-fail (status blocked)", "soft-fail")
            # The rising curve is labelled above its end, plateaus just below the line.
            rising = ys[-1] > ys[len(ys) // 2]
            label = f"platform key, {pol} ({ys[-1]:,})"
            y, va = (ys[-1] * 1.35, "bottom") if rising else (ys[-1] / 1.35, "top")
        ax.text(119, y, label, color=INK, fontsize=7, ha="right", va=va)
    ax.set_yscale("symlog", linthresh=1)
    ax.set_ylim(-0.2, 60000)
    ax.set_yticks([0, 1, 10, 100, 1000, 10000], ["0", "1", "10", "100", "1k", "10k"])
    ax.set_xlim(0, 120)
    ax.set_xticks(range(0, 121, 30))
    ax.set_xlabel("minutes after the user revokes", color=INK2, fontsize=7.5)
    ax.set_ylabel("forged signatures accepted", color=INK2, fontsize=7.5)
    ax.yaxis.grid(True, color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(out.with_suffix(".png"), dpi=200)
    fig.savefig(out.with_suffix(".pdf"))
    plt.close(fig)
