from __future__ import annotations

import math
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")  # headless backend so scripts never block on GUI windows
import matplotlib.dates as mdates
import matplotlib.pyplot as plt
import numpy as np
import polars as pl

from src.stats_model import analyze_statistics, poisson_pmf

# Clean, consistent visual palette
BLUE = "#2563eb"
DARK = "#0f172a"
ORANGE = "#ea580c"
RED = "#dc2626"
GREEN = "#16a34a"
SLATE = "#64748b"
LIGHT_BLUE = "#93c5fd"


def _style_ax(ax: plt.Axes) -> None:
    ax.grid(True, linestyle="--", linewidth=0.6, alpha=0.45)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)


def plot_attack_timeline(
    series: pl.DataFrame,
    attempts_df: pl.DataFrame,
    results: dict[str, Any],
    out_path: Path,
) -> None:
    """Line + bar timeline with rolling mean, SPC +3sigma limit, anomalies, and accepted logins."""
    bm = results["bucket_minutes"]
    rw = results["rolling_window"]
    ucl = results["spc"]["ucl_3sigma"]
    ts = series["bucket"].to_list()
    tries = series["weighted_tries"].to_numpy()
    rolling = series["rolling_mean"].to_numpy()
    is_anom = series["is_spc_anomaly"].to_numpy()

    fig, ax = plt.subplots(figsize=(11, 4.8))
    width_days = (bm / 1440.0) * 0.85
    ax.bar(ts, tries, width=width_days, color=LIGHT_BLUE, alpha=0.75, label=f"Failed tries / {bm}m")
    ax.plot(ts, rolling, color=DARK, linewidth=2.0, label=f"{rw}-bucket rolling mean")
    ax.axhline(ucl, color=RED, linestyle="--", linewidth=1.4, label=f"SPC UCL (μ + 3σ = {ucl:.1f})")

    if np.any(is_anom):
        anom_ts = [t for t, flag in zip(ts, is_anom) if flag]
        anom_vals = tries[is_anom]
        ax.scatter(
            anom_ts,
            anom_vals,
            color=RED,
            s=42,
            zorder=5,
            edgecolor="white",
            linewidth=0.6,
            label=f"Anomalies > 3σ ({int(np.sum(is_anom))})",
        )

    accepted = attempts_df.filter(pl.col("outcome") == "accepted")
    if not accepted.is_empty():
        for i, row in enumerate(accepted.head(5).iter_rows(named=True)):
            ax.axvline(
                row["ts"],
                color=GREEN,
                linestyle=":",
                linewidth=1.5,
                label="Accepted login" if i == 0 else None,
            )

    ax.set_title(f"SSH Failed Attempts Timeline with Rolling Mean & ±3σ Control Limit ({bm}m buckets)", fontsize=12, fontweight="bold")
    ax.set_xlabel("Timestamp")
    ax.set_ylabel(f"Weighted failed tries per {bm}m")
    locator = mdates.AutoDateLocator()
    ax.xaxis.set_major_locator(locator)
    ax.xaxis.set_major_formatter(mdates.ConciseDateFormatter(locator))
    ax.legend(loc="upper left", frameon=True, facecolor="white", framealpha=0.9, fontsize=8.5)
    _style_ax(ax)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def plot_distribution_poisson(
    series: pl.DataFrame,
    results: dict[str, Any],
    out_path: Path,
) -> None:
    """Two-panel histogram: full empirical distribution & zoomed observed vs. Poisson(lambda)."""
    bm = results["bucket_minutes"]
    vals = series["weighted_tries"].to_numpy()
    mean = results["descriptive"]["mean"]
    median = results["descriptive"]["median"]
    ucl = results["spc"]["ucl_3sigma"]
    lam_base = results["poisson"]["lambda_baseline"]
    lam_glob = results["poisson"]["lambda_global"]
    disp = results["descriptive"]["dispersion_ratio"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.5))

    # Left: full distribution on log y-axis so extreme attack bursts remain visible
    bins = np.linspace(0, max(float(vals.max()), 1.0), min(30, max(10, int(vals.max()) + 1)))
    ax1.hist(vals, bins=bins, color=BLUE, edgecolor="white", alpha=0.82)
    ax1.set_yscale("log")
    ax1.axvline(mean, color=ORANGE, linestyle="--", linewidth=1.6, label=f"Mean = {mean:.2f}")
    ax1.axvline(median, color=GREEN, linestyle="-.", linewidth=1.5, label=f"Median = {median:.1f}")
    ax1.axvline(ucl, color=RED, linestyle=":", linewidth=1.6, label=f"μ + 3σ = {ucl:.1f}")
    ax1.set_title(f"Full Distribution (log scale, Var/Mean = {disp:.1f}×)", fontsize=11, fontweight="bold")
    ax1.set_xlabel(f"Weighted failed tries per {bm}m")
    ax1.set_ylabel("Number of buckets (log scale)")
    ax1.legend(frameon=True, facecolor="white", framealpha=0.9, fontsize=8.5)
    _style_ax(ax1)

    # Right: zoomed comparison of empirical PMF vs Poisson(lambda)
    k_max = int(min(max(12, math.ceil(max(lam_glob, lam_base) * 3.0) + 4), max(int(vals.max()), 12)))
    ks = np.arange(0, k_max + 1)
    emp_counts = np.array([np.sum(vals == k) for k in ks], dtype=float)
    emp_pmf = emp_counts / len(vals)
    p_base = poisson_pmf(ks, lam_base)
    p_glob = poisson_pmf(ks, lam_glob)

    ax2.bar(ks, emp_pmf, width=0.72, color=LIGHT_BLUE, edgecolor=BLUE, linewidth=0.7, alpha=0.8, label="Observed (empirical)")
    ax2.plot(ks, p_base, marker="o", markersize=4, color=GREEN, linewidth=1.8, label=f"Poisson baseline (λ={lam_base:.2f})")
    ax2.plot(ks, p_glob, marker="s", markersize=3.5, color=ORANGE, linestyle="--", linewidth=1.5, label=f"Poisson global (λ={lam_glob:.2f})")
    ax2.set_title(f"Empirical vs. Poisson PMF (zoomed 0–{k_max})", fontsize=11, fontweight="bold")
    ax2.set_xlabel(f"Weighted failed tries k per {bm}m")
    ax2.set_ylabel("Probability P(X = k)")
    ax2.legend(frameon=True, facecolor="white", framealpha=0.9, fontsize=8.5)
    _style_ax(ax2)

    fig.suptitle("Frequency Distribution & Poisson Baseline Fit", fontsize=12.5, fontweight="bold", y=1.01)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close(fig)


def plot_offender_risk_scatter(
    attempts_df: pl.DataFrame,
    bf_alerts: pl.DataFrame,
    results: dict[str, Any],
    out_path: Path,
) -> None:
    """Scatter plot of failing IPs showing AND/OR risk quadrants and brute-force alert status."""
    fails = attempts_df.filter(pl.col("outcome") == "failed")
    ao = results["and_or_ip_risk"]
    vol_thr = ao["vol_threshold"]
    user_thr = ao["users_threshold"]

    bf_ips = set(bf_alerts["ip"].to_list()) if not bf_alerts.is_empty() else set()
    ip_df = (
        fails.group_by("ip")
        .agg(
            weighted_tries=pl.col("weight").sum(),
            uniq_users=pl.col("user").drop_nulls().n_unique(),
        )
        .sort("weighted_tries", descending=True)
    )

    users = ip_df["uniq_users"].to_numpy()
    tries = ip_df["weighted_tries"].to_numpy()
    ips = ip_df["ip"].to_list()
    is_bf = np.array([ip in bf_ips for ip in ips])

    # Small deterministic jitter on integer x-axis so overlapping IPs remain visible
    rng = np.random.default_rng(42)
    users_j = users + rng.uniform(-0.18, 0.18, size=len(users))

    fig, ax = plt.subplots(figsize=(9.5, 5.5))
    ax.scatter(
        users_j[~is_bf],
        tries[~is_bf],
        s=55,
        color=SLATE,
        alpha=0.75,
        edgecolor="white",
        linewidth=0.6,
        label=f"No BF alert ({int(np.sum(~is_bf))})",
    )
    if np.any(is_bf):
        ax.scatter(
            users_j[is_bf],
            tries[is_bf],
            s=80,
            color=RED,
            alpha=0.88,
            edgecolor="white",
            linewidth=0.7,
            label=f"Triggered BF alert ({int(np.sum(is_bf))})",
        )

    ax.axhline(vol_thr, color=ORANGE, linestyle="--", linewidth=1.3, label=f"Event A: tries ≥ {vol_thr}")
    ax.axvline(user_thr, color=BLUE, linestyle="--", linewidth=1.3, label=f"Event B: users ≥ {user_thr}")

    ax.set_yscale("log")
    # Annotate top 6 offenders by volume, nudging nearby labels apart vertically
    placed: list[tuple[float, float]] = []
    for ip, x, y in list(zip(ips, users_j, tries))[:6]:
        label = ip if len(ip) <= 22 else ip[:19] + "..."
        dy = 4
        if any(abs(x - px) < 5.0 and abs(np.log10(max(y, 1)) - np.log10(max(py, 1))) < 0.2 for px, py in placed):
            dy = -13
        placed.append((x, y))
        ax.annotate(label, (x, y), xytext=(6, dy), textcoords="offset points", fontsize=8, color=DARK)

    subtitle = (
        f"P(A)={ao['p_a']*100:.1f}%  |  P(B)={ao['p_b']*100:.1f}%  |  "
        f"P(A AND B)={ao['p_and']*100:.1f}%  |  P(A OR B)={ao['p_or']*100:.1f}%"
    )
    ax.set_title(f"Attacker IP Risk Profile (AND / OR Quadrants)\n{subtitle}", fontsize=11.5, fontweight="bold")
    ax.set_xlabel("Distinct targeted usernames (slight horizontal jitter)")
    ax.set_ylabel("Total weighted failed tries (log scale)")
    ax.set_xlim(left=max(-0.5, float(users_j.min()) - 0.8), right=float(users_j.max()) + max(2.0, float(users_j.max()) * 0.18))
    ax.legend(loc="lower right", frameon=True, facecolor="white", framealpha=0.9, fontsize=8.5)
    _style_ax(ax)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def plot_rule_sweep_tradeoff(sweep_df: pl.DataFrame, out_path: Path) -> None:
    """Compare brute-force alert volume vs. failed-attempt coverage across window & threshold."""
    bf = sweep_df.filter(pl.col("rule_type") == "brute_force")
    if bf.is_empty():
        return

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.3))
    palette = {"1m": BLUE, "5m": ORANGE, "15m": GREEN, "1h": RED}

    for window in bf["window"].unique(maintain_order=True).to_list():
        sub = bf.filter(pl.col("window") == window).sort("threshold")
        thrs = sub["threshold"].to_numpy()
        alerts = sub["total_alerts"].to_numpy()
        cov = sub["attempt_share"].to_numpy() * 100.0
        color = palette.get(window, DARK)
        ax1.plot(thrs, alerts, marker="o", linewidth=2.0, color=color, label=f"window = {window}")
        ax2.plot(thrs, cov, marker="o", linewidth=2.0, color=color, label=f"window = {window}")

    ax1.set_title("Alert Volume vs. Threshold", fontsize=11, fontweight="bold")
    ax1.set_xlabel("Threshold (min weighted tries)")
    ax1.set_ylabel("Total brute-force alerts")
    ax1.legend(frameon=True, facecolor="white", framealpha=0.9)
    _style_ax(ax1)

    ax2.set_title("Failed-Attempt Coverage vs. Threshold", fontsize=11, fontweight="bold")
    ax2.set_xlabel("Threshold (min weighted tries)")
    ax2.set_ylabel("Share of failed tries captured (%)")
    ax2.set_ylim(0, 100)
    ax2.legend(frameon=True, facecolor="white", framealpha=0.9)
    _style_ax(ax2)

    fig.suptitle("Brute-Force Rule Tuning Tradeoff (Noise vs. Coverage)", fontsize=12.5, fontweight="bold", y=1.01)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close(fig)


def plot_monte_carlo_peak(results: dict[str, Any], out_path: Path) -> None:
    """Histogram of simulated peak buckets under quiet Poisson baseline vs. observed max burst."""
    mc = results["monte_carlo"]
    peaks = np.array(mc["simulated_peaks_sample"])
    obs_peak = mc["observed_peak"]
    p99 = mc["p99_simulated_peak"]
    lam = mc["baseline_lambda"]
    bm = results["bucket_minutes"]

    fig, ax = plt.subplots(figsize=(9.5, 4.4))
    unique_vals = np.arange(int(peaks.min()), int(peaks.max()) + 2) - 0.5
    if len(unique_vals) <= 45:
        ax.hist(peaks, bins=unique_vals, color=BLUE, edgecolor="white", alpha=0.82, label=f"Simulated peaks (n={mc['n_simulations']:,})")
    else:
        ax.hist(peaks, bins=30, color=BLUE, edgecolor="white", alpha=0.82, label=f"Simulated peaks (n={mc['n_simulations']:,})")

    ax.axvline(p99, color=ORANGE, linestyle="--", linewidth=1.7, label=f"99th percentile = {p99:.0f}")
    ax.axvline(obs_peak, color=RED, linestyle="-", linewidth=2.2, label=f"Observed peak = {obs_peak}")

    # Annotate observed peak clearly even when far to the right of the baseline distribution
    ax.annotate(
        f"Observed peak: {obs_peak}\nP(≥ {obs_peak}) = {mc['p_peak_ge_observed']:.4f}",
        xy=(obs_peak, ax.get_ylim()[1] * 0.65),
        xytext=(-10, 0),
        textcoords="offset points",
        ha="right",
        fontsize=8.5,
        fontweight="bold",
        color=RED,
        bbox={"boxstyle": "round,pad=0.3", "facecolor": "white", "edgecolor": RED, "alpha": 0.9},
    )

    ax.set_title(
        f"Monte Carlo Null Test: Peak Failed Tries per {bm}m Under Quiet Poisson(λ={lam:.2f})",
        fontsize=11.5,
        fontweight="bold",
    )
    ax.set_xlabel(f"Maximum failed tries in {results['n_buckets']:,} simulated {bm}m buckets")
    ax.set_ylabel("Simulation count")
    ax.legend(loc="upper center", frameon=True, facecolor="white", framealpha=0.9, fontsize=8.5)
    _style_ax(ax)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    plt.close(fig)


def generate_all_figures(
    attempts_df: pl.DataFrame,
    bf_alerts: pl.DataFrame,
    sweep_df: pl.DataFrame,
    series: pl.DataFrame,
    stats_results: dict[str, Any],
    figures_dir: str | Path = "reports/figures",
) -> list[Path]:
    """Generate all diagnostic, statistical, and tuning figures as PNG files."""
    out = Path(figures_dir)
    out.mkdir(parents=True, exist_ok=True)
    saved: list[Path] = []

    if series.is_empty():
        return saved

    p1 = out / "01_attack_timeline.png"
    plot_attack_timeline(series, attempts_df, stats_results, p1)
    saved.append(p1)

    p2 = out / "02_distribution_poisson.png"
    plot_distribution_poisson(series, stats_results, p2)
    saved.append(p2)

    p3 = out / "03_offender_risk_scatter.png"
    plot_offender_risk_scatter(attempts_df, bf_alerts, stats_results, p3)
    saved.append(p3)

    if not sweep_df.is_empty():
        p4 = out / "04_rule_sweep_tradeoff.png"
        plot_rule_sweep_tradeoff(sweep_df, p4)
        saved.append(p4)

    p5 = out / "05_monte_carlo_peak.png"
    plot_monte_carlo_peak(stats_results, p5)
    saved.append(p5)

    return saved


def run_visualize(
    attempts_path: str | Path = "data/processed/attempts.parquet",
    sweep_path: str | Path = "reports/rule_sweep.csv",
    figures_dir: str | Path = "reports/figures",
    bucket_minutes: int | None = None,
) -> list[Path]:
    from src.detect import find_brute_force

    attempts_df = pl.read_parquet(attempts_path)
    bf_alerts = find_brute_force(attempts_df, window="5m", threshold=10)
    sweep_df = pl.read_csv(sweep_path) if Path(sweep_path).exists() else pl.DataFrame()
    series, stats_results = analyze_statistics(attempts_df, bucket_minutes=bucket_minutes)
    saved = generate_all_figures(attempts_df, bf_alerts, sweep_df, series, stats_results, figures_dir)
    print(f"Saved {len(saved)} figure(s) to {figures_dir}:")
    for p in saved:
        print(f"  - {p}")
    return saved


if __name__ == "__main__":
    run_visualize()
