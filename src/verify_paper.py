"""Recalculate the numbers printed in the paper and compare them. Nothing here is a fixed "OK".

Run after the pipeline:  python -m src.verify_paper
Writes reports/SSH/paper_check.md and ends with an error code if any number differs.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import numpy as np
import polars as pl

from src.deduplicate import collapse_attempts
from src.detect import (find_brute_force, find_distributed_waves, find_fail_then_accept,
                        find_password_spraying, merge_alert_incidents)

RAW_FAILED = re.compile(r"sshd\[\d+\]: (?:message repeated (\d+) times: \[ )?Failed password for .* from \S+ port")


def count_raw(path: Path) -> tuple[int, int, int, int]:
    """Independent check: read the raw log without parse.py or deduplicate.py."""
    lines = guesses = repeated = accepted = 0
    with path.open(encoding="utf-8", errors="replace") as file:
        for line in file:
            lines += 1
            accepted += ": Accepted " in line
            if m := RAW_FAILED.search(line):
                n = int(m[1] or 1)
                guesses += n
                repeated += n if m[1] else 0
    return lines, guesses, repeated, accepted


def collect(raw: Path, processed: Path, reports: Path) -> list[tuple[str, str, float, float, int]]:
    """Rows of (place in paper, claim, printed value, new value, decimals)."""
    rows = []
    def add(place, claim, printed, value, decimals=0):
        rows.append((place, claim, printed, float(value), decimals))

    events = pl.read_parquet(processed / "events.parquet")
    att = pl.read_parquet(processed / "attempts.parquet")
    failed = att.filter(pl.col("outcome") == "failed")
    res = json.loads((reports / "analytics.json").read_text(encoding="utf-8"))
    grid = pl.read_csv(reports / "rule_grid.csv")
    lines, guesses, repeated, accepted = count_raw(raw)
    metrics = collapse_attempts(events)[1]
    N = failed.height

    # Data and method
    add("Table I", "log lines", 655147, lines)
    add("Table I", "failed guesses (pipeline)", 344631, N)
    add("Section III.B", "failed guesses (raw file, separate count)", 344631, guesses)
    add("Table I", "source addresses", 1008, failed["ip"].n_unique())
    add("Table I", "usernames", 1747, failed["user"].n_unique())
    add("Table I", "accepted logins", 182, accepted)
    add("Section III.B", "guesses from repeated messages", 184011, repeated)
    add("Table II", "all failure messages", 514282, metrics["raw_failed_lines"])
    add("Table II", "Failed password lines only", 197587, metrics["failed_password_lines"])
    add("Table II", "merge within 5 s", 194647, metrics["merge_5s_attempts"])
    for gap in (30, 60, 300, 600):
        add("Section III.B", f"guesses with {gap} s of silence", 344631, collapse_attempts(events, gap)[1]["failed_attempts"])

    # Descriptive
    per_day = failed.group_by(pl.col("ts").dt.date()).len()["len"]
    ip = failed.group_by("ip").agg(n=pl.len(), sessions=pl.col("pid").n_unique())
    top = np.sort(ip["n"].to_numpy())[::-1]
    d = res["descriptive"]
    add("Fig. 2", "guesses on the busiest day", 77389, per_day.max())
    for key, printed in (("hours", 564), ("mean", 611), ("median", 50), ("std", 1060), ("p95", 2891), ("max", 5638), ("outlier_hours", 32), ("mean_without_outliers", 415), ("std_without_outliers", 697)):
        add("Table IV", key, printed, d[key])
    add("Fig. 3", "share of top address (%)", 25, top[0] / N * 100)
    add("Fig. 3", "share of top 10 (%)", 75, top[:10].sum() / N * 100)
    add("Section IV.A", "guesses for root (%)", 94, (failed["user"] == "root").mean() * 100)

    # Rules
    bf, sp = find_brute_force(att, "5m", 10), find_password_spraying(att)
    fta = find_fail_then_accept(att)
    add("Table V", "brute-force incidents", 492, merge_alert_incidents(bf, ["ip", "user"], "5m").height)
    add("Table V", "brute-force addresses", 130, bf["ip"].n_unique())
    add("Table V", "spraying alerts", 234, sp.height)
    add("Table V", "spraying addresses", 99, sp["ip"].n_unique())
    add("Section IV.A", "spraying addresses without brute force", 63, len(set(sp["ip"]) - set(bf["ip"])))
    add("Table V", "distributed alerts", 14, find_distributed_waves(att).height)
    add("Table V", "fail-then-accept alerts", 25, fta.height)
    add("Section IV.A", "largest number of earlier failures", 5, fta["prior_weighted_tries"].max())
    logged_in = set(att.filter(pl.col("outcome") == "accepted")["ip"])
    add("Section IV.A", "accepted logins from brute-force addresses", 0, len(logged_in & set(bf["ip"])))

    # Diagnostic
    c, ao, mc = res["diagnostic"]["correlation"], res["diagnostic"]["and_or"], res["diagnostic"]["burst_test"]
    add("Fig. 4", "r guesses/addresses, log", .44, c["pearson_log"][0][1], 2)
    add("Section IV.B", "r guesses/addresses, no log", .03, c["pearson"][0][1], 2)
    add("Fig. 4", "r guesses/logins, log", .10, c["pearson_log"][0][3], 2)
    for key, printed in (("p_a", 29.4), ("p_b", 24.9), ("p_and", 18.4), ("p_and_if_independent", 7.3)):
        add("Section IV.B", key + " (%)", printed, ao[key] * 100, 1)
    add("Section IV.B", "largest simulated peak", 736, mc["largest_simulated_peak"])
    six = ip.filter(pl.col("n") == 6)
    at6, at7 = (set(find_brute_force(att, "15m", t)["ip"]) for t in (6, 7))
    add("Section IV.B", "addresses with exactly six guesses", 370, six.height)
    add("Section IV.B", "of these in one connection", 359, (six["sessions"] == 1).sum())
    add("Section IV.D", "addresses lost from 6 to 7", 413, len(at6 - at7))
    add("Section IV.D", "of these with exactly six guesses", 357, len((at6 - at7) & set(six["ip"])))
    others = ip.filter(pl.col("ip").is_in(list(at6 - at7)) & (pl.col("n") != 6))["n"]
    add("Section IV.D", "other lost addresses", 56, len(others))
    add("Section IV.D", "of these with a multiple of six", 46, (others % 6 == 0).sum())
    add("Section V.A", "login addresses hit by the rule at 6", 0, len(logged_in & at6))
    add("Section V.A", "login addresses hit by the rule at 5", 1, len(logged_in & set(find_brute_force(att, "15m", 5)["ip"])))

    # Predictive
    f, e = res["predictive"]["forecast"], res["predictive"]["early_warning"]
    add("Table VI", "MSE average", 6.89, f["test_mse_mean"], 2)
    add("Table VI", "MSE last hour", 2.24, f["test_mse_last_hour"], 2)
    add("Table VI", "MSE AR model", 1.73, f["test_mse_ar"], 2)
    add("Table VI", "AR order", 13, f["best_order"])
    add("Table VII", "accuracy always no (%)", 82, e["majority_accuracy"] * 100)
    for name, vals in (("decision tree", (73, .70, 35, 67)), ("random forest", (74, .70, 36, 63))):
        m = e["models"][name]
        add("Table VII", name + " accuracy (%)", vals[0], m["accuracy"] * 100)
        add("Table VII", name + " balanced accuracy", vals[1], m["balanced_accuracy"], 2)
        add("Table VII", name + " precision (%)", vals[2], m["precision"] * 100)
        add("Table VII", name + " recall (%)", vals[3], m["recall"] * 100)

    # Prescriptive
    for t, inc, g, a in ((5, 48.1, 96.7, 57.5), (6, 44.4, 96.5, 55.8), (7, 23.0, 95.5, 14.8), (50, 4.1, 92.9, 5.7)):
        r = grid.filter((pl.col("window") == "15m") & (pl.col("threshold") == t)).row(0, named=True)
        add("Fig. 6", f"incidents per day at {t}", inc, r["incidents_per_day"], 1)
        add("Fig. 6", f"guess coverage at {t} (%)", g, r["guess_coverage"] * 100, 1)
        add("Fig. 6", f"address coverage at {t} (%)", a, r["address_coverage"] * 100, 1)
    best = {r["budget"]: r for r in res["prescriptive"]}
    for budget, minutes, t, g, a in ((5, 60, 35, 93.5, 6.5), (10, 15, 14, 94.3, 10.4), (20, 15, 8, 95.3, 14.2), (50, 60, 5, 96.8, 57.8)):
        r = best[budget]
        add("Table VIII", f"budget {budget}: window (min)", minutes, {"1m": 1, "5m": 5, "15m": 15, "30m": 30, "1h": 60}[r["window"]])
        add("Table VIII", f"budget {budget}: threshold", t, r["threshold"])
        add("Table VIII", f"budget {budget}: guesses (%)", g, r["guess_coverage"] * 100, 1)
        add("Table VIII", f"budget {budget}: addresses (%)", a, r["address_coverage"] * 100, 1)
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="data/raw/SSH.log")
    ap.add_argument("--processed-dir", default="data/processed/SSH")
    ap.add_argument("--reports-dir", default="reports/SSH")
    args = ap.parse_args()
    rows = collect(Path(args.input), Path(args.processed_dir), Path(args.reports_dir))
    out = ["# Check of the numbers in the paper", "", "| Place | Claim | Paper | Recalculated | Result |", "|---|---|---:|---:|---|"]
    wrong = 0
    for place, claim, printed, value, dec in rows:
        ok = abs(value - printed) <= 0.5 * 10 ** -dec + 1e-9
        wrong += not ok
        out.append(f"| {place} | {claim} | {printed:,.{dec}f} | {value:,.{dec}f} | {'ok' if ok else '**DIFFERENT**'} |")
    out.insert(1, f"\n{len(rows) - wrong} of {len(rows)} numbers match.")
    Path(args.reports_dir, "paper_check.md").write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"{len(rows) - wrong} of {len(rows)} numbers in the paper match.")
    for line in out:
        if "DIFFERENT" in line:
            print(line)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
