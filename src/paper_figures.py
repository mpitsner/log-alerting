"""Draw all figures of the paper. Run after src.analytics:  python -m src.paper_figures"""
from __future__ import annotations

import argparse
import json
from datetime import date, datetime
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.dates as mdates
import matplotlib.pyplot as plt
import numpy as np
import polars as pl
from matplotlib.colors import LinearSegmentedColormap
from matplotlib.patches import FancyBboxPatch

BLUE, ORANGE, INK, MUTED, GRID = "#257de0", "#f47230", "#191919", "#666666", "#e7e7e7"
plt.rcParams.update({
    "font.family": "sans-serif", "font.sans-serif": ["Arial", "Liberation Sans", "DejaVu Sans"],
    "font.size": 8, "axes.labelsize": 8, "axes.edgecolor": "#999999", "axes.labelcolor": INK,
    "xtick.color": MUTED, "ytick.color": MUTED, "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "axes.grid.axis": "y", "grid.color": GRID, "axes.axisbelow": True,
    "figure.facecolor": "white", "savefig.dpi": 400})
W = 3.45  # width of one IEEE column in inches


def save(fig, path):
    fig.tight_layout(pad=.4); fig.savefig(path); plt.close(fig)


def workflow(path):
    steps = [("Raw log", "655,147 lines"), ("Prepare", "parse, count each guess once"),
             ("Descriptive", "What happened?"), ("Diagnostic", "Why did it happen?"),
             ("Predictive", "What comes next?"), ("Prescriptive", "Which rule should we use?")]
    fig, ax = plt.subplots(figsize=(W, 2.5)); ax.axis("off"); ax.set_xlim(0, 10); ax.set_ylim(0, 12)
    for i, (name, text) in enumerate(steps):
        y = 10.4 - 2 * i
        ax.add_patch(FancyBboxPatch((.3, y), 9.4, 1.35, boxstyle="round,pad=0,rounding_size=.2",
                                    fc="#e9f2fc" if i > 1 else "#f3f3f3", ec=BLUE if i > 1 else "#999999", lw=.9))
        ax.text(.7, y + .67, name, va="center", weight="bold", color=INK)
        ax.text(9.3, y + .67, text, va="center", ha="right", color=INK)
        if i < 5:
            ax.annotate("", (5, y - .65), (5, y), arrowprops=dict(arrowstyle="-|>", color=MUTED, lw=.9))
    fig.subplots_adjust(0, 0, 1, 1); fig.savefig(path); plt.close(fig)


def daily(failed, path):
    d = failed.group_by(pl.col("ts").dt.date().alias("d")).len().sort("d")
    fig, ax = plt.subplots(figsize=(W, 2.1))
    ax.axvspan(date(2016, 12, 23), date(2016, 12, 28), color="#f0f0f0", lw=0)
    ax.bar(d["d"].to_list(), d["len"].to_numpy(), width=.8, color=BLUE, align="center")
    ax.text(mdates.date2num(date(2016, 12, 26)) - .5, 40000, "almost no\nlog entries", ha="center", color=MUTED, fontsize=6.5)
    ax.yaxis.set_major_formatter(lambda v, _: f"{v:,.0f}")
    ax.xaxis.set_major_locator(mdates.DayLocator(bymonthday=[10, 15, 20, 25, 30, 1, 5])); ax.xaxis.set_major_formatter(mdates.DateFormatter("%d %b"))
    ax.set_xticks([date(2016, 12, 10), date(2016, 12, 17), date(2016, 12, 24), date(2016, 12, 31), date(2017, 1, 7)])
    ax.set_ylabel("Failed guesses per day"); save(fig, path)


def concentration(failed, path):
    n = np.sort(failed.group_by("ip").len()["len"].to_numpy())[::-1]
    share = np.cumsum(n) / n.sum() * 100; k = np.arange(1, len(n) + 1)
    fig, ax = plt.subplots(figsize=(W, 2.1)); ax.plot(k, share, color=BLUE, lw=2)
    ax.set_xscale("log"); ax.set_ylim(0, 105); ax.set_xticks([1, 10, 100, 1000], ["1", "10", "100", "1,000"]); ax.minorticks_off()
    for p in (1, 10, 100):
        ax.plot(p, share[p - 1], "o", color=BLUE, ms=6, mec="white", clip_on=False)
        ax.annotate(f"top {p}: {share[p-1]:.0f}%", (p, share[p - 1]), xytext=(7, -11), textcoords="offset points", color=INK)
    ax.set_xlabel("Number of most active addresses (log scale)"); ax.set_ylabel("Share of all guesses (%)"); save(fig, path)


def correlation(res, path):
    c = res["diagnostic"]["correlation"]; m = np.array(c["pearson_log"])
    names = ["Guesses", "Addresses", "Users", "Logins"]
    fig, ax = plt.subplots(figsize=(W, 2.3)); ax.grid(False)
    im = ax.imshow(m, cmap=LinearSegmentedColormap.from_list("b", ["#ffffff", BLUE]), vmin=0, vmax=1)
    for i in range(4):
        for j in range(4):
            ax.text(j, i, f"{m[i, j]:.2f}", ha="center", va="center", color="white" if m[i, j] > .9 else INK)
    ax.set_xticks(range(4), names); ax.set_yticks(range(4), names); ax.tick_params(length=0, labelcolor=INK, labelsize=7)
    ax.spines[:].set_visible(False); cb = fig.colorbar(im, ax=ax, label="Correlation r"); cb.outline.set_visible(False); save(fig, path)


def forecast(res, path):
    f = res["predictive"]["forecast"]; t = [datetime.fromisoformat(s) for s in f["test_hours"]]
    fig, ax = plt.subplots(figsize=(W, 2.2))
    ax.plot(t, np.array(f["actual"]) + 1, color=BLUE, lw=1.6, label="Actual")
    ax.plot(t, np.array(f["predicted"]) + 1, color=ORANGE, lw=1.6, ls="--", label="Predicted one hour ahead")
    ax.set_yscale("log"); ax.set_ylim(1, 20000); ax.xaxis.set_major_locator(mdates.DayLocator()); ax.xaxis.set_major_formatter(mdates.DateFormatter("%d %b"))
    ax.set_ylabel("Guesses per hour + 1 (log scale)"); ax.legend(frameon=False, loc="upper right", ncols=2, fontsize=7); save(fig, path)


def threshold(grid, chosen, path):
    g = grid.filter(pl.col("window") == "15m").sort("threshold"); x = g["threshold"]
    fig, (a, b) = plt.subplots(2, 1, figsize=(W, 3.4), sharex=True)
    a.plot(x, g["incidents_per_day"], color=BLUE, lw=2); a.set_ylabel("Incidents per day"); a.set_ylim(0)
    b.plot(x, g["guess_coverage"] * 100, color=BLUE, lw=2); b.plot(x, g["address_coverage"] * 100, color=ORANGE, lw=2)
    b.set_ylim(0, 105); b.set_ylabel("Covered (%)"); b.set_xlabel("Threshold (failures in 15 min)")
    b.text(99, 81, "Guesses", ha="right", color=INK); b.text(99, 12, "Source addresses", ha="right", color=INK)
    for ax in (a, b):
        ax.axvline(chosen, color=MUTED, lw=1, ls=":")
    a.text(chosen + 2, a.get_ylim()[1] * .85, f"chosen: {chosen}", color=INK); b.set_xlim(0, 101); save(fig, path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--attempts", default="data/processed/SSH/attempts.parquet"); ap.add_argument("--reports-dir", default="reports/SSH")
    args = ap.parse_args(); rep = Path(args.reports_dir); out = rep / "paper_figures"; out.mkdir(parents=True, exist_ok=True)
    failed = pl.read_parquet(args.attempts).filter(pl.col("outcome") == "failed")
    res = json.loads((rep / "analytics.json").read_text(encoding="utf-8")); grid = pl.read_csv(rep / "rule_grid.csv")
    chosen = next(r for r in res["prescriptive"] if r["budget"] == 10)
    workflow(out / "fig1_workflow.png"); daily(failed, out / "fig2_daily.png"); concentration(failed, out / "fig3_concentration.png")
    correlation(res, out / "fig4_correlation.png"); forecast(res, out / "fig5_forecast.png"); threshold(grid, chosen["threshold"], out / "fig6_threshold.png")
    print(f"Saved 6 figures in {out}")


if __name__ == "__main__":
    main()
