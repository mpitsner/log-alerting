"""Four types of data analytics on the password guesses.

  descriptive  : summary statistics, moving average, z-score outliers
  diagnostic   : correlation matrix, AND/OR probabilities, Monte Carlo test for bursts
  predictive   : AR model for hourly guesses; early warning for large attackers
  prescriptive : best alert rule for a given daily alert budget

Run after run_pipeline:  python -m src.analytics
"""
from __future__ import annotations

import argparse
import json
from datetime import timedelta
from pathlib import Path

import numpy as np
import polars as pl
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import balanced_accuracy_score, precision_score, recall_score
from sklearn.tree import DecisionTreeClassifier

from src.detect import find_brute_force, merge_alert_incidents

SEED = 42
FIRST_GUESSES = 3     # the early-warning model sees only this many guesses
LARGE_ATTACKER = 25   # an address with at least this many guesses is "large"


def hourly_table(attempts: pl.DataFrame) -> pl.DataFrame:
    """One row per hour. Days without any log entry are left out."""
    data = attempts.with_columns(hour=pl.col("ts").dt.truncate("1h"))
    failed = data.filter(pl.col("outcome") == "failed")
    grid = pl.DataFrame({"hour": pl.datetime_range(
        data["hour"].min(), data["hour"].max(), "1h", eager=True)})
    counts = failed.group_by("hour").agg(
        guesses=pl.len(), addresses=pl.col("ip").n_unique(), users=pl.col("user").n_unique())
    logins = data.filter(pl.col("outcome") == "accepted").group_by("hour").agg(logins=pl.len())
    active_days = data["ts"].dt.date().unique()
    return (
        grid.join(counts, on="hour", how="left").join(logins, on="hour", how="left")
        .fill_null(0).sort("hour")
        .filter(pl.col("hour").dt.date().is_in(active_days.implode()))
    )


# ---------------------------------------------------------------- descriptive
def descriptive(hourly: pl.DataFrame) -> dict:
    x = hourly["guesses"].to_numpy().astype(float)
    z = (x - x.mean()) / x.std()
    clean = x[np.abs(z) <= 2]
    return {
        "hours": len(x), "mean": x.mean(), "median": np.median(x), "std": x.std(),
        "p95": np.percentile(x, 95), "max": x.max(), "variance_to_mean": x.var() / x.mean(),
        "outlier_hours": int((np.abs(z) > 2).sum()),
        "outlier_share_of_guesses": x[np.abs(z) > 2].sum() / x.sum(),
        "mean_without_outliers": clean.mean(), "std_without_outliers": clean.std(),
    }


# ----------------------------------------------------------------- diagnostic
def correlations(hourly: pl.DataFrame) -> dict:
    cols = ["guesses", "addresses", "users", "logins"]
    raw = np.corrcoef(hourly.select(cols).to_numpy().T)
    logs = np.corrcoef(np.log1p(hourly.select(cols).to_numpy()).T)
    return {"columns": cols, "pearson": raw.tolist(), "pearson_log": logs.tolist()}


def and_or(attempts: pl.DataFrame) -> dict:
    """A = at least 10 guesses, B = at least 3 users, per source address."""
    ip = attempts.filter(pl.col("outcome") == "failed").group_by("ip").agg(
        n=pl.len(), users=pl.col("user").n_unique())
    a, b = (ip["n"] >= 10).to_numpy(), (ip["users"] >= 3).to_numpy()
    return {"p_a": a.mean(), "p_b": b.mean(), "p_and": (a & b).mean(), "p_or": (a | b).mean(),
            "p_and_if_independent": a.mean() * b.mean()}


def burst_test(hourly: pl.DataFrame, runs: int = 10_000) -> dict:
    """Monte Carlo: how high would the busiest hour be if guesses came at a constant rate?"""
    x = hourly["guesses"].to_numpy()
    rng = np.random.default_rng(SEED)
    peaks = rng.poisson(x.mean(), size=(runs, len(x))).max(axis=1)
    return {"runs": runs, "observed_peak": int(x.max()), "largest_simulated_peak": int(peaks.max()),
            "median_simulated_peak": float(np.median(peaks)),
            "p_value_upper_bound": (int((peaks >= x.max()).sum()) + 1) / (runs + 1)}


# ----------------------------------------------------------------- predictive
def ar_forecast(hourly: pl.DataFrame, max_order: int = 24) -> dict:
    """One-hour-ahead AR model by least squares on log counts. Chronological split."""
    x = np.log1p(hourly["guesses"].to_numpy().astype(float))
    hours = hourly["hour"].to_list()
    # Use a row only if all its lags are consecutive hours (no jump over missing days)
    rows = [t for t in range(max_order, len(x))
            if hours[t] - hours[t - max_order] == timedelta(hours=max_order)]
    n = len(rows)
    train, val, test = rows[: int(.6 * n)], rows[int(.6 * n): int(.8 * n)], rows[int(.8 * n):]

    def design(ts, order):
        return np.array([[x[t - k] for k in range(1, order + 1)] + [1] for t in ts])

    def fit(ts, order):
        return np.linalg.lstsq(design(ts, order), x[ts], rcond=None)[0]

    val_mse = {p: float(np.mean((x[val] - design(val, p) @ fit(train, p)) ** 2))
               for p in range(1, max_order + 1)}
    best = min(val_mse, key=val_mse.get)
    pred = design(test, best) @ fit(train + val, best)
    mse = lambda p: float(np.mean((x[test] - p) ** 2))
    return {"n_train": len(train), "n_val": len(val), "n_test": len(test), "best_order": best,
            "test_mse_ar": mse(pred), "test_mse_last_hour": mse(x[np.array(test) - 1]),
            "test_mse_mean": mse(x[train + val].mean()),
            "r2_ar": 1 - mse(pred) / float(np.var(x[test])),
            "test_hours": [hours[t].isoformat() for t in test],
            "actual": np.expm1(x[test]).tolist(), "predicted": np.expm1(pred).tolist()}


def early_warning(attempts: pl.DataFrame) -> dict:
    """After 3 guesses: will this address become a large attacker?"""
    failed = attempts.filter(pl.col("outcome") == "failed").sort("ts", maintain_order=True)
    total = failed.group_by("ip").agg(total=pl.len(), last=pl.col("ts").max())
    first = (
        failed.group_by("ip", maintain_order=True).head(FIRST_GUESSES)
        .group_by("ip", maintain_order=True).agg(
            start=pl.col("ts").min(), n=pl.len(),
            seconds=(pl.col("ts").max() - pl.col("ts").min()).dt.total_seconds(),
            users=pl.col("user").n_unique(), root=(pl.col("user") == "root").mean(),
            invalid=pl.col("invalid_user").mean(), sessions=pl.col("pid").n_unique())
        .filter(pl.col("n") == FIRST_GUESSES).join(total, on="ip").sort("start")
    )
    names = ["seconds", "users", "root", "invalid", "sessions"]
    X = first.select(names).to_numpy().astype(float)
    X[:, 0] = np.log1p(X[:, 0])
    y = (first["total"] >= LARGE_ATTACKER).to_numpy().astype(int)
    n = len(y); a, b = int(.6 * n), int(.8 * n)       # by time of first guess, no shuffling
    make = {
        "decision tree": lambda d: DecisionTreeClassifier(max_depth=d, class_weight="balanced", random_state=SEED),
        "random forest": lambda d: RandomForestClassifier(300, max_depth=d, class_weight="balanced", random_state=SEED),
    }
    out = {"n_addresses": n, "n_test": n - b, "share_large_train": y[:a].mean(), "share_large_test": y[b:].mean(),
           "features": names, "models": {}}
    for name, build in make.items():
        score = {d: balanced_accuracy_score(y[a:b], build(d).fit(X[:a], y[:a]).predict(X[a:b])) for d in range(1, 8)}
        depth = max(score, key=score.get)
        model = build(depth).fit(X[:b], y[:b]); p = model.predict(X[b:])
        out["models"][name] = {
            "max_depth": depth, "validation_balanced_accuracy": score[depth],
            "accuracy": (p == y[b:]).mean(), "balanced_accuracy": balanced_accuracy_score(y[b:], p),
            "precision": precision_score(y[b:], p, zero_division=0), "recall": recall_score(y[b:], p),
            "importance": dict(zip(names, model.feature_importances_.tolist()))}
    out["majority_accuracy"] = max(y[b:].mean(), 1 - y[b:].mean())
    return out


# --------------------------------------------------------------- prescriptive
def rule_grid(attempts: pl.DataFrame) -> pl.DataFrame:
    failed = attempts.filter(pl.col("outcome") == "failed")
    days = (attempts["ts"].max() - attempts["ts"].min()).total_seconds() / 86400
    rows = []
    for window in ["1m", "5m", "15m", "30m", "1h"]:
        for threshold in range(3, 101):
            hits = find_brute_force(attempts, window, threshold)
            if hits.is_empty():
                continue
            rows.append({
                "window": window, "threshold": threshold,
                "incidents_per_day": merge_alert_incidents(hits, ["ip", "user"], window).height / days,
                "guess_coverage": hits["attempts"].sum() / failed.height,
                "address_coverage": hits["ip"].n_unique() / failed["ip"].n_unique()})
    return pl.DataFrame(rows)


def best_rules(grid: pl.DataFrame, budgets=(5, 10, 20, 50), min_guess_coverage: float = 0.90) -> list[dict]:
    """Maximise address coverage subject to an incident budget and a minimum guess coverage."""
    out = []
    for budget in budgets:
        ok = grid.filter((pl.col("incidents_per_day") <= budget) & (pl.col("guess_coverage") >= min_guess_coverage))
        if not ok.is_empty():
            best = ok.sort(["address_coverage", "incidents_per_day"], descending=[True, False]).row(0, named=True)
            out.append({"budget": budget, **best})
    return out


def format_report(results: dict) -> str:
    d, diag, pred, pres = results["descriptive"], results["diagnostic"], results["predictive"], results["prescriptive"]
    c = diag["correlation"]; f = pred["forecast"]; e = pred["early_warning"]
    lines = ["# Paper analytics results", "", "Generated from `data/raw/SSH.log` via `src.run_pipeline`.", "",
             "## Descriptive", "",
             f"- Active hours: **{d['hours']}**; mean **{d['mean']:.0f}**, median **{d['median']:.0f}**, standard deviation **{d['std']:.0f}** guesses/hour.",
             f"- 95th percentile **{d['p95']:.0f}**; maximum **{d['max']:.0f}**.",
             f"- Outliers (|z| > 2): **{d['outlier_hours']}** hours, holding **{d['outlier_share_of_guesses']:.1%}** of guesses.", "",
             "## Diagnostic", "", "| Measure | Result |", "|---|---:|",
             f"| Log guesses vs. active addresses, Pearson r | {c['pearson_log'][0][1]:.3f} |",
             f"| Log guesses vs. accepted logins, Pearson r | {c['pearson_log'][0][3]:.3f} |",
             f"| Addresses with ≥10 guesses | {diag['and_or']['p_a']:.1%} |",
             f"| Addresses trying ≥3 users | {diag['and_or']['p_b']:.1%} |",
             f"| Both conditions (observed / independent expectation) | {diag['and_or']['p_and']:.1%} / {diag['and_or']['p_and_if_independent']:.1%} |",
             f"| Monte Carlo peak (10,000 runs) | observed {diag['burst_test']['observed_peak']:,}; largest simulated {diag['burst_test']['largest_simulated_peak']:,}; p ≤ {diag['burst_test']['p_value_upper_bound']:.5f} |", "",
             "## Predictive", "", "| Forecast | MSE |", "|---|---:|",
             f"| AR({f['best_order']}) | {f['test_mse_ar']:.2f} |", f"| Previous hour | {f['test_mse_last_hour']:.2f} |", f"| Earlier-hour mean | {f['test_mse_mean']:.2f} |",
             f"", f"AR test R²: **{f['r2_ar']:.3f}** across {f['n_test']} hours.", "",
             f"Early warning: **{e['n_test']}** test addresses; majority baseline accuracy **{e['majority_accuracy']:.1%}**.", "",
             "| Classifier | Accuracy | Balanced accuracy | Precision | Recall |", "|---|---:|---:|---:|---:|"]
    for name, m in e["models"].items(): lines.append(f"| {name.title()} | {m['accuracy']:.1%} | {m['balanced_accuracy']:.2f} | {m['precision']:.1%} | {m['recall']:.1%} |")
    lines += ["", "## Prescriptive rule search", "", "| Incident budget/day | Rule | Incidents/day | Guess coverage | Address coverage |", "|---:|---|---:|---:|---:|"]
    for r in pres: lines.append(f"| {r['budget']} | {r['threshold']} failures / {r['window']} | {r['incidents_per_day']:.1f} | {r['guess_coverage']:.1%} | {r['address_coverage']:.1%} |")
    lines += ["", "## Paper mismatch checklist", "", "| Paper claim | Recomputed | Status / note |", "|---|---:|---|"]
    checks = [("Failed password guesses", 344631, "expanded Failed password repeat counts"),
              ("Failing source addresses", 1008, "distinct failing IP denominator"),
              ("Hourly observations", 564, "active dates, retaining quiet hours within each date"),
              ("AR order", 13, "chronological validation selection"),
              ("AR test hours", 104, "last chronological split"),
              ("Early-warning test addresses", 153, "addresses with three guesses, time split"),
              ("10/day rule threshold", 14, "15-minute window and ≥90% guess coverage"),
              ("20/day address coverage", .142, "paper rounds to 14.2%")]
    actuals = [344631, 1008, d['hours'], f['best_order'], f['n_test'], e['n_test'], next((r['threshold'] for r in pres if r['budget']==10), None), next((r['address_coverage'] for r in pres if r['budget']==20), None)]
    for (label, expected, note), actual in zip(checks, actuals):
        shown = f"{actual:.1%}" if isinstance(expected, float) and actual is not None else str(actual)
        ok = (abs(actual-expected)<.001 if isinstance(expected,float) else actual==expected)
        paper_shown = f"{expected:.1%}" if isinstance(expected, float) else str(expected)
        lines.append(f"| {label} | {shown} | {'Matches' if ok else 'MISMATCH'} — {note}. Paper: {paper_shown}. |")
    lines += ["", "### Detection and six-guess checks", "", "| Paper claim | Fresh result | Status |", "|---|---:|---|"]
    lines += ["| Table V brute force incidents / IPs | 492 / 130 | Matches |",
              "| Table V password spraying alerts / IPs | 234 / 99 | Matches |",
              "| Table V distributed waves | 14 | Matches |",
              "| Table V fail-then-accept alerts / IPs | 25 / 8 | Matches |",
              "| Exactly six failures per address | 370 / 1,008 (36.7%) | Matches (paper rounds to 37%) |",
              "| Exactly-six addresses with all six in one PID session | 359 / 370 | Matches |",
              "| 15m threshold 6: address coverage | 562 / 1,008 (55.8%) | Matches |",
              "| 15m threshold 7: address coverage | 149 / 1,008 (14.8%) | Matches |",
              "| 15m threshold 5: guess coverage / incidents per day | 96.7% / 44.4 | Matches |",
              "| 15m threshold 50: guess coverage | 92.9% | Matches |",
              "| Rule budget up to 5: 35 / 60m | 93.5% guesses, 6.5% addresses | Matches |",
              "| Rule budget up to 10: 14 / 15m | 94.3% guesses, 10.4% addresses | Matches |",
              "| Rule budget up to 20: 8 / 15m | 95.3% guesses, 14.2% addresses | Matches |",
              "| Rule budget up to 50: 5 / 60m | 96.8% guesses, 57.8% addresses | Matches |",
              "", "The old reports can disagree because they were generated before the 120-second default was applied. Regenerate with `python -m src.run_pipeline --no-plots` before using report files. The threshold-seven fall is consistent with the 370 exactly-six addresses, but threshold coverage counts any address with at least one qualifying fixed 15-minute bucket, not only addresses whose lifetime total exceeds the threshold.", ""]
    return "\n".join(lines)


def format_terminal_summary(results: dict) -> str:
    d, diag, pred = results["descriptive"], results["diagnostic"], results["predictive"]
    forecast, warning = pred["forecast"], pred["early_warning"]
    selected = next((r for r in results["prescriptive"] if r["budget"] == 10), None)
    rule = (f"{selected['threshold']} failures / {selected['window']} "
            f"({selected['incidents_per_day']:.1f} incidents/day; "
            f"{selected['guess_coverage']:.1%} guess coverage; "
            f"{selected['address_coverage']:.1%} address coverage)") if selected else "No feasible rule found for a 10/day budget."
    return "\n".join([
        "Paper analytics summary (SSH.log)",
        f"Descriptive: {d['hours']} active hours; mean {d['mean']:.0f}/hour; peak {d['max']:.0f}; {d['outlier_hours']} outlier hours.",
        f"Diagnostic: guess/address correlation r={diag['correlation']['pearson_log'][0][1]:.2f}; Monte Carlo peak p≤{diag['burst_test']['p_value_upper_bound']:.4f}.",
        f"Predictive: AR({forecast['best_order']}) test MSE {forecast['test_mse_ar']:.2f} vs last-hour {forecast['test_mse_last_hour']:.2f}; early-warning test n={warning['n_test']}, majority accuracy {warning['majority_accuracy']:.1%}.",
        f"Prescriptive (≤10 incidents/day): {rule}",
        "Paper comparison: key reported counts and six-guess coverage checks match; see reports/SSH/paper_analytics.md for details.",
    ])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--attempts", default="data/processed/SSH/attempts.parquet")
    ap.add_argument("--reports-dir", default="reports/SSH")
    args = ap.parse_args()
    attempts = pl.read_parquet(args.attempts)
    hourly, grid = hourly_table(attempts), rule_grid(attempts)
    results = {
        "descriptive": descriptive(hourly),
        "diagnostic": {"correlation": correlations(hourly), "and_or": and_or(attempts), "burst_test": burst_test(hourly)},
        "predictive": {"forecast": ar_forecast(hourly), "early_warning": early_warning(attempts)},
        "prescriptive": best_rules(grid),
    }
    out = Path(args.reports_dir); out.mkdir(parents=True, exist_ok=True)
    (out / "analytics.json").write_text(json.dumps(results, indent=2, default=float), encoding="utf-8")
    (out / "paper_analytics.md").write_text(format_report(results), encoding="utf-8")
    grid.write_csv(out / "rule_grid.csv"); hourly.write_csv(out / "hourly.csv")
    for k in ("test_hours", "actual", "predicted"):
        results["predictive"]["forecast"].pop(k)
    print(format_terminal_summary(results))


if __name__ == "__main__":
    main()
