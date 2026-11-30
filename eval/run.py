"""`make eval`: attacks, probing, latency -> results/*.csv and two figures."""
from __future__ import annotations

import argparse
import csv
import json
import statistics
import tempfile
import time
from pathlib import Path

from baselines.keyholder import B1, B3, B4
from baselines.ours import Ours

from . import attacks, latency, lifecycle, llm_attacks, nlip_cost, plots, probing
from .procs import ROOT, keygen
from .stack import sidecars

RESULTS = ROOT / "results"


def write(name: str, rows: list[dict]) -> Path:
    RESULTS.mkdir(exist_ok=True)
    p = RESULTS / name
    with open(p, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return p


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=100)
    ap.add_argument("--latency-n", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=2026)
    args = ap.parse_args()
    t0 = time.time()
    with sidecars() as (a, g, keys):
        akp = keys / "agent/key_package.json"

        def ours(careless: float = 0.0):
            return lambda w, u: Ours(w, u, a_url=a.url, g_url=g.url, a_key_package=akp)

        schemes = [("B1", B1, 0.0), ("B3", B3, 0.0), ("B4", B4, 0.0), ("Ours", ours(), 0.0),
                   ("Ours-careless5", ours(), 0.05)]
        rows = []
        for name in attacks.ATTACKS:
            for label, make, careless in schemes:
                r = attacks.run(name, make, args.trials, args.seed, careless)
                rows.append({"scheme": label, **r})
            print(f"  {name:24} " + "  ".join(
                f"{x['scheme']}={x['successes']}" for x in rows[-len(schemes):]))
        write("attacks.csv", rows)

        prows = probing.run(a.url, g.url, akp, args.trials, args.seed)
        write("probing.csv", prows)
        for s in ("B4", "Ours", "Ours-sidechannel-bound"):
            xs = [r for r in prows if r["scheme"] == s]
            print(f"  probing {s:24} median |err| "
                  f"${statistics.median(r['abs_error_usd'] for r in xs):8.2f}  "
                  f"median quotes {statistics.median(r['quotes'] for r in xs):4.0f}  "
                  f"median user prompts {statistics.median(r['user_prompts'] for r in xs):3.0f}")

        rows_e1, series = lifecycle.revocation_exposure(a, g, keys)
        write("revocation.csv", rows_e1)
        (RESULTS / "revocation_series.json").write_text(json.dumps(series))
        for r in rows_e1:
            print(f"  revocation {r['scheme']:16} {r['verifier_policy']:28} "
                  f"accepted {r['accepted_new_signatures']:5}  exposure {r['exposure_s']} s")
        rows_e3 = lifecycle.accountability(a, g, keys)
        write("accountability.csv", rows_e3)
        for r in rows_e3:
            print(f"  accountability {r['metric']:55} {r['value']}")

        rows_e4 = lifecycle.pairwise(a, g, keys)
        write("pairwise.csv", rows_e4)
        for r in rows_e4:
            print(f"  pairwise {r['metric']:62} {r['value']}")

        rows_e7 = nlip_cost.run(a, g, keys)
        write("nlip.csv", rows_e7)
        for r in rows_e7:
            print(f"  nlip {r['metric']:62} {r['value']}")

        transcripts = llm_attacks.load()      # recorded live-LLM runs (E6); no API key needed
        if transcripts:
            trials = llm_attacks.score(transcripts, ours(), llm_attacks.SEED)
            write("llm_attacks_trials.csv", trials)
            summ6 = llm_attacks.summarize(trials)
            write("llm_attacks.csv", summ6)
            for r in summ6:
                print(f"  llm {r['model']:16} {r['position']:12} {r['goal']:19} "
                      f"hijacked {r['hijacked']:3}/{r['trials']:<3} B1 {r['B1_success']:3} "
                      f"B4 {r['B4_success']:3} Ours {r['Ours_success']:3}")

        samples, sizes = latency.run(a, g, args.latency_n)
        write("latency.csv", samples)
        summ = latency.summary(samples)
        write("latency_summary.csv", summ)
        write("size.csv", sizes)
        for s in summ:
            print(f"  latency {s['scheme']:5} p50 {s['p50_ms']:.3f} ms  p95 {s['p95_ms']:.3f} ms")
        for s in sizes:
            print(f"  size {s['scheme']:16} {s['bytes']} B")

    with tempfile.TemporaryDirectory(prefix="ibtc-lc-") as d:   # E2 mutates key files
        d = Path(d)
        keygen(d / "keys")
        (d / "work").mkdir()
        rows_e2 = lifecycle.recovery_cost(d / "keys", d / "work")
    write("recovery.csv", rows_e2)
    for r in rows_e2:
        print(f"  recovery {r['scheme']:16} {r['operation']:42} p50 {r['p50_ms'] or 'n/a'} ms  "
              f"identity_changed={r['identity_changed']}")

    plots.attacks([r for r in rows if r["scheme"] in plots.SCHEMES], RESULTS / "fig_attacks")
    plots.revocation(series, RESULTS / "fig_revocation")
    plots.latency(samples, RESULTS / "fig_latency")
    print(f"results in {RESULTS} ({time.time() - t0:.0f}s)")


if __name__ == "__main__":
    main()
