from __future__ import annotations

import json
import math
from datetime import timedelta
from pathlib import Path
from typing import Any

import numpy as np
import polars as pl


def choose_bucket_minutes(attempts_df: pl.DataFrame) -> int:
    """Pick a readable time-bucket width based on the dataset's total span."""
    if attempts_df.is_empty():
        return 1
    span_hours = (attempts_df["ts"].max() - attempts_df["ts"].min()).total_seconds() / 3600.0
    if span_hours <= 12:
        return 1
    if span_hours <= 168:
        return 15
    return 60


def build_time_series(
    attempts_df: pl.DataFrame,
    bucket_minutes: int | None = None,
    rolling_window: int = 15,
    z_threshold: float = 3.0,
) -> tuple[pl.DataFrame, int]:
    """Aggregate failed weighted tries into regular time buckets with rolling mean & Z-scores."""
    if bucket_minutes is None:
        bucket_minutes = choose_bucket_minutes(attempts_df)

    fails = attempts_df.filter(pl.col("outcome") == "failed").sort("ts")
    if fails.is_empty():
        empty = pl.DataFrame(
            schema={
                "bucket": pl.Datetime,
                "weighted_tries": pl.Int64,
                "attempts": pl.UInt32,
                "rolling_mean": pl.Float64,
                "z_score": pl.Float64,
                "is_spc_anomaly": pl.Boolean,
            }
        )
        return empty, bucket_minutes

    every = f"{bucket_minutes}m"
    min_ts = attempts_df["ts"].min()
    max_ts = attempts_df["ts"].max()

    start_bucket = min_ts - timedelta(
        minutes=min_ts.minute % bucket_minutes,
        seconds=min_ts.second,
        microseconds=min_ts.microsecond,
    )
    end_bucket = max_ts - timedelta(
        minutes=max_ts.minute % bucket_minutes,
        seconds=max_ts.second,
        microseconds=max_ts.microsecond,
    )

    grid = pl.DataFrame(
        {"bucket": pl.datetime_range(start_bucket, end_bucket, interval=every, eager=True)}
    )

    counts = (
        fails.with_columns(pl.col("ts").dt.truncate(every).alias("bucket"))
        .group_by("bucket")
        .agg(
            weighted_tries=pl.col("weight").sum().cast(pl.Int64),
            attempts=pl.len().cast(pl.UInt32),
        )
    )

    series = (
        grid.join(counts, on="bucket", how="left")
        .with_columns(
            pl.col("weighted_tries").fill_null(0),
            pl.col("attempts").fill_null(0),
        )
        .sort("bucket")
    )

    vals = series["weighted_tries"].to_numpy().astype(float)
    mean = float(np.mean(vals))
    std = float(np.std(vals, ddof=0))  # population std for SPC control limits
    z_scores = (vals - mean) / std if std > 0 else np.zeros_like(vals)

    series = series.with_columns(
        pl.col("weighted_tries")
        .rolling_mean(window_size=min(rolling_window, max(series.height, 1)), min_samples=1)
        .alias("rolling_mean"),
        pl.Series("z_score", z_scores),
        pl.Series("is_spc_anomaly", z_scores > z_threshold),
    )
    return series, bucket_minutes


def poisson_pmf(k: np.ndarray, lam: float) -> np.ndarray:
    """Exact Poisson PMF P(X = k) using log-gamma for numerical stability."""
    if lam <= 0:
        return np.where(k == 0, 1.0, 0.0)
    log_p = k * math.log(lam) - lam - np.array([math.lgamma(float(val) + 1.0) for val in k])
    return np.exp(log_p)


def poisson_tail_prob(threshold: int, lam: float) -> float:
    """Compute P(X >= threshold) under Poisson(lam)."""
    if threshold <= 0:
        return 1.0
    if lam <= 0:
        return 0.0
    ks = np.arange(0, threshold)
    cdf_below = float(np.sum(poisson_pmf(ks, lam)))
    return max(0.0, min(1.0, 1.0 - cdf_below))


def analyze_statistics(
    attempts_df: pl.DataFrame,
    bucket_minutes: int | None = None,
    rolling_window: int = 15,
    z_threshold: float = 3.0,
    alert_threshold: int = 10,
    ip_vol_threshold: int = 10,
    ip_users_threshold: int = 3,
    n_sim: int = 10_000,
    seed: int = 42,
) -> tuple[pl.DataFrame, dict[str, Any]]:
    """Run descriptive stats, SPC Z-scores, Poisson fit, Monte Carlo, and AND/OR risk analysis."""
    series, bucket_minutes = build_time_series(
        attempts_df,
        bucket_minutes=bucket_minutes,
        rolling_window=rolling_window,
        z_threshold=z_threshold,
    )

    if series.is_empty():
        return series, {
            "bucket_minutes": bucket_minutes,
            "n_buckets": 0,
            "descriptive": {},
            "spc": {},
            "poisson": {},
            "monte_carlo": {},
            "and_or_ip_risk": {},
        }

    vals = series["weighted_tries"].to_numpy().astype(float)
    n_buckets = int(vals.size)
    mean = float(np.mean(vals))
    var = float(np.var(vals, ddof=0))
    std = float(np.sqrt(var))
    median = float(np.median(vals))
    p95 = float(np.percentile(vals, 95))
    obs_min = int(np.min(vals))
    obs_max = int(np.max(vals))
    skewness = float(np.mean(((vals - mean) / std) ** 3)) if std > 0 else 0.0
    dispersion_ratio = (var / mean) if mean > 0 else 0.0  # == 1.0 for pure Poisson

    # Statistical Process Control (SPC) limits: mu + 2*sigma and mu + 3*sigma
    ucl_2sigma = mean + 2.0 * std
    ucl_3sigma = mean + z_threshold * std
    n_above_2sigma = int(np.sum(vals > ucl_2sigma))
    n_above_3sigma = int(np.sum(vals > ucl_3sigma))
    emp_prob_ge_thresh = float(np.mean(vals >= alert_threshold))

    # Poisson baseline: compare global mean lambda vs quiet-baseline lambda (excluding >3sigma spikes)
    non_spike = vals[vals <= ucl_3sigma]
    lambda_global = mean
    lambda_baseline = float(np.mean(non_spike)) if non_spike.size else mean
    # Also note non-zero rate would inflate; quiet-baseline keeps idle 0s so it models background noise
    pois_ge_global = poisson_tail_prob(alert_threshold, lambda_global)
    pois_ge_baseline = poisson_tail_prob(alert_threshold, lambda_baseline)

    # Monte Carlo simulation: how big would peaks be under a quiet Poisson(lambda_baseline) process?
    rng = np.random.default_rng(seed)
    # Use vectorized draws in chunks if n_sim * n_buckets is very large
    max_peaks = np.empty(n_sim, dtype=np.int64)
    any_ge_thresh = 0
    chunk = max(1, min(n_sim, 200_000 // max(n_buckets, 1)))
    pos = 0
    while pos < n_sim:
        size = min(chunk, n_sim - pos)
        sim = rng.poisson(lam=lambda_baseline, size=(size, n_buckets))
        row_max = sim.max(axis=1)
        max_peaks[pos : pos + size] = row_max
        any_ge_thresh += int(np.sum(row_max >= alert_threshold))
        pos += size

    mc_p_any_ge_thresh = any_ge_thresh / n_sim
    mc_p_peak_ge_obs = float(np.mean(max_peaks >= obs_max))
    mc_mean_peak = float(np.mean(max_peaks))
    mc_p95_peak = float(np.percentile(max_peaks, 95))
    mc_p99_peak = float(np.percentile(max_peaks, 99))

    # AND / OR joint probability analysis across failing IPs (Lecture 2 slides 82-85)
    fails = attempts_df.filter(pl.col("outcome") == "failed")
    ip_stats = (
        fails.group_by("ip")
        .agg(
            weighted_tries=pl.col("weight").sum(),
            uniq_users=pl.col("user").drop_nulls().n_unique(),
        )
    )
    n_ips = int(ip_stats.height)
    cond_a = ip_stats["weighted_tries"].to_numpy() >= ip_vol_threshold
    cond_b = ip_stats["uniq_users"].to_numpy() >= ip_users_threshold
    p_a = float(np.mean(cond_a)) if n_ips else 0.0
    p_b = float(np.mean(cond_b)) if n_ips else 0.0
    p_and = float(np.mean(cond_a & cond_b)) if n_ips else 0.0
    p_or = float(np.mean(cond_a | cond_b)) if n_ips else 0.0

    results: dict[str, Any] = {
        "bucket_minutes": bucket_minutes,
        "rolling_window": rolling_window,
        "n_buckets": n_buckets,
        "alert_threshold": alert_threshold,
        "descriptive": {
            "mean": round(mean, 4),
            "median": round(median, 4),
            "std": round(std, 4),
            "variance": round(var, 4),
            "min": obs_min,
            "p95": round(p95, 2),
            "max": obs_max,
            "skewness": round(skewness, 3),
            "dispersion_ratio": round(dispersion_ratio, 2),
        },
        "spc": {
            "z_threshold": z_threshold,
            "ucl_2sigma": round(ucl_2sigma, 2),
            "ucl_3sigma": round(ucl_3sigma, 2),
            "anomalies_2sigma": n_above_2sigma,
            "anomalies_3sigma": n_above_3sigma,
            "empirical_p_ge_threshold": round(emp_prob_ge_thresh, 4),
        },
        "poisson": {
            "lambda_global": round(lambda_global, 4),
            "lambda_baseline": round(lambda_baseline, 4),
            "p_ge_threshold_global": round(pois_ge_global, 6),
            "p_ge_threshold_baseline": round(pois_ge_baseline, 6),
        },
        "monte_carlo": {
            "n_simulations": n_sim,
            "seed": seed,
            "baseline_lambda": round(lambda_baseline, 4),
            "mean_simulated_peak": round(mc_mean_peak, 2),
            "p95_simulated_peak": round(mc_p95_peak, 2),
            "p99_simulated_peak": round(mc_p99_peak, 2),
            "observed_peak": obs_max,
            "p_any_bucket_ge_threshold": round(mc_p_any_ge_thresh, 4),
            "p_peak_ge_observed": round(mc_p_peak_ge_obs, 6),
            "simulated_peaks_sample": max_peaks.tolist(),
        },
        "and_or_ip_risk": {
            "n_ips": n_ips,
            "event_a_label": f"weighted_tries >= {ip_vol_threshold}",
            "event_b_label": f"uniq_users >= {ip_users_threshold}",
            "vol_threshold": ip_vol_threshold,
            "users_threshold": ip_users_threshold,
            "count_a": int(np.sum(cond_a)),
            "count_b": int(np.sum(cond_b)),
            "count_and": int(np.sum(cond_a & cond_b)),
            "count_or": int(np.sum(cond_a | cond_b)),
            "p_a": round(p_a, 4),
            "p_b": round(p_b, 4),
            "p_and": round(p_and, 4),
            "p_or": round(p_or, 4),
        },
    }
    return series, results


def format_stats_summary(results: dict[str, Any]) -> str:
    """Format a concise, interpretable summary of the statistical & probability models."""
    if not results.get("n_buckets"):
        return "No failed attempts available for statistical modeling."

    bm = results["bucket_minutes"]
    d = results["descriptive"]
    s = results["spc"]
    p = results["poisson"]
    mc = results["monte_carlo"]
    ao = results["and_or_ip_risk"]
    thr = results["alert_threshold"]

    lines = [
        f"Bucket width: {bm}m ({results['n_buckets']:,} intervals incl. quiet periods)",
        "",
        "Descriptive stats (weighted failed tries per bucket):",
        f"  mean={d['mean']:.2f}, median={d['median']:.2f}, std={d['std']:.2f}, "
        f"p95={d['p95']:.1f}, max={d['max']}, skewness={d['skewness']:.2f}",
        f"  dispersion (Var/Mean) = {d['dispersion_ratio']:.2f}x  "
        "(1.0x = pure Poisson; >>1x = heavily bursty / overdispersed)",
        "",
        f"SPC / Z-score anomaly detection (UCL = mean + {s['z_threshold']:.0f}σ = {s['ucl_3sigma']:.2f}):",
        f"  buckets > 2σ ({s['ucl_2sigma']:.2f}): {s['anomalies_2sigma']}  |  "
        f"buckets > 3σ ({s['ucl_3sigma']:.2f}): {s['anomalies_3sigma']}",
        "",
        f"Poisson vs. empirical probability of >= {thr} tries in a {bm}m bucket:",
        f"  empirical P_obs(X >= {thr}):       {s['empirical_p_ge_threshold'] * 100:.2f}%",
        f"  Poisson global  (λ={p['lambda_global']:.2f}):    {p['p_ge_threshold_global'] * 100:.4f}%",
        f"  Poisson baseline (λ={p['lambda_baseline']:.2f}):   {p['p_ge_threshold_baseline'] * 100:.4f}%  (spikes excluded)",
        "",
        f"Monte Carlo simulation ({mc['n_simulations']:,} runs of {results['n_buckets']:,} quiet {bm}m buckets, λ={mc['baseline_lambda']:.2f}):",
        f"  expected max peak: mean={mc['mean_simulated_peak']:.1f}, "
        f"95th pct={mc['p95_simulated_peak']:.1f}, 99th pct={mc['p99_simulated_peak']:.1f}",
        f"  observed max peak: {mc['observed_peak']}  ->  P(peak >= {mc['observed_peak']} by chance) = {mc['p_peak_ge_observed']:.6f}",
        f"  P(any bucket >= {thr} by chance): {mc['p_any_bucket_ge_threshold'] * 100:.2f}%",
        "",
        f"Joint AND / OR IP risk ({ao['n_ips']} failing IPs):",
        f"  A ({ao['event_a_label']}): {ao['count_a']}/{ao['n_ips']} ({ao['p_a'] * 100:.1f}%)",
        f"  B ({ao['event_b_label']}):      {ao['count_b']}/{ao['n_ips']} ({ao['p_b'] * 100:.1f}%)",
        f"  A AND B (high-volume multi-user): {ao['count_and']}/{ao['n_ips']} ({ao['p_and'] * 100:.1f}%)",
        f"  A OR B  (any elevated risk):      {ao['count_or']}/{ao['n_ips']} ({ao['p_or'] * 100:.1f}%)",
    ]
    return "\n".join(lines)


def save_stats_outputs(
    series: pl.DataFrame,
    results: dict[str, Any],
    processed_dir: str | Path = "data/processed",
    reports_dir: str | Path = "reports",
) -> list[Path]:
    """Persist the binned time series, JSON summary (without raw MC array), and SPC anomalies CSV."""
    proc = Path(processed_dir)
    rep = Path(reports_dir)
    proc.mkdir(parents=True, exist_ok=True)
    rep.mkdir(parents=True, exist_ok=True)

    saved: list[Path] = []
    if not series.is_empty():
        series_path = proc / "minute_series.parquet"
        series.write_parquet(series_path)
        saved.append(series_path)

        anomalies = series.filter(pl.col("is_spc_anomaly")).sort("weighted_tries", descending=True)
        if not anomalies.is_empty():
            anom_path = rep / "spc_anomalies.csv"
            anomalies.write_csv(anom_path)
            saved.append(anom_path)

    # Strip the large raw simulation sample array before saving JSON
    json_payload = {
        k: (
            {sk: sv for sk, sv in v.items() if sk != "simulated_peaks_sample"}
            if k == "monte_carlo" and isinstance(v, dict)
            else v
        )
        for k, v in results.items()
    }
    json_path = rep / "stats_summary.json"
    json_path.write_text(json.dumps(json_payload, indent=2), encoding="utf-8")
    saved.append(json_path)
    return saved


def run_stats_analysis(
    attempts_path: str | Path = "data/processed/attempts.parquet",
    processed_dir: str | Path = "data/processed",
    reports_dir: str | Path = "reports",
    bucket_minutes: int | None = None,
) -> tuple[pl.DataFrame, dict[str, Any]]:
    attempts_df = pl.read_parquet(attempts_path)
    series, results = analyze_statistics(attempts_df, bucket_minutes=bucket_minutes)
    save_stats_outputs(series, results, processed_dir=processed_dir, reports_dir=reports_dir)
    print(format_stats_summary(results))
    return series, results


if __name__ == "__main__":
    run_stats_analysis()
