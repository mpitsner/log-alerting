from __future__ import annotations

import argparse
from pathlib import Path

from src.deduplicate import collapse_attempts
from src.detect import (
    find_brute_force,
    find_distributed_waves,
    find_fail_then_accept,
    find_password_spraying,
    merge_alert_incidents,
)
from src.evaluate import format_actionable_summary, format_sweep_summary, sweep_rules
from src.parse import parse_openssh_log
from src.stats_model import analyze_statistics, format_stats_summary, save_stats_outputs
from src.visualize import generate_all_figures
from src.analytics import main as run_paper_analytics


def main() -> None:
    parser = argparse.ArgumentParser(description="SSH brute-force alert tuning pipeline for the Loghub SSH.log dataset")
    parser.add_argument("--input", default="data/raw/SSH.log", help="Path to the project's SSH.log dataset")
    parser.add_argument("--anchor-year", type=int, default=2016, help="Starting year for syslog lines")
    parser.add_argument("--processed-dir", default=None, help="Output dir for Parquet files (defaults to data/processed/<log_stem>)")
    parser.add_argument("--reports-dir", default=None, help="Output dir for CSV/JSON/PNG outputs (defaults to reports/<log_stem>)")
    parser.add_argument("--gap-seconds", type=int, default=120, help="Session silence boundary used by the paper")
    parser.add_argument("--bucket-minutes", type=int, default=None, help="Time-series bucket size in minutes (auto if omitted)")
    parser.add_argument("--no-plots", action="store_true", help="Skip generating Matplotlib PNG charts")
    args = parser.parse_args()

    log_stem = Path(args.input).stem
    processed_dir = Path(args.processed_dir) if args.processed_dir else Path("data/processed") / log_stem
    reports_dir = Path(args.reports_dir) if args.reports_dir else Path("reports") / log_stem
    processed_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    print("=== 1. Parsing raw OpenSSH log ===")
    events_df, _ = parse_openssh_log(
        input_path=args.input,
        output_dir=processed_dir,
        anchor_year=args.anchor_year,
    )

    print("\n=== 2. Collapsing multi-line retries ===")
    attempts_df, metrics = collapse_attempts(events_df, gap_seconds=args.gap_seconds)
    attempts_df.write_parquet(processed_dir / "attempts.parquet")
    print(f"Raw failed lines (weighted): {metrics['raw_failed_lines']:,}")
    print(f"Collapsed failed attempts:   {metrics['failed_attempts']:,}")
    print(f"Inflation ratio:             {metrics['inflation_ratio']:.2f}x")

    print("\n=== 3. Detection & offender summary ===")
    bf = find_brute_force(attempts_df, window="5m", threshold=10)
    bf_inc = merge_alert_incidents(bf, ["ip", "user"], window="5m")
    spray = find_password_spraying(attempts_df, window="15m", min_users=5)
    waves = find_distributed_waves(attempts_df, window="10m", min_ips=5)
    fta = find_fail_then_accept(attempts_df, lookback_minutes=15)

    print(format_actionable_summary(attempts_df, bf, spray, waves, fta, bf_incidents=bf_inc))

    saved_reports: list[Path] = []
    if not bf.is_empty():
        p = reports_dir / "brute_force_alerts.csv"
        bf.write_csv(p)
        saved_reports.append(p)
    if not bf_inc.is_empty():
        p = reports_dir / "brute_force_incidents.csv"
        bf_inc.write_csv(p)
        saved_reports.append(p)
    if not spray.is_empty():
        p = reports_dir / "password_spraying_alerts.csv"
        spray.write_csv(p)
        saved_reports.append(p)
    if not waves.is_empty():
        p = reports_dir / "distributed_waves.csv"
        waves.write_csv(p)
        saved_reports.append(p)
    if not fta.is_empty():
        p = reports_dir / "fail_then_accept.csv"
        fta.write_csv(p)
        saved_reports.append(p)

    print("\n=== 4. Rule sweep summary ===")
    sweep_df = sweep_rules(attempts_df)
    sweep_path = reports_dir / "rule_sweep.csv"
    sweep_df.write_csv(sweep_path)
    saved_reports.append(sweep_path)
    print(format_sweep_summary(sweep_df))

    print("\n=== 5. Statistics & probability modeling ===")
    series, stats_results = analyze_statistics(attempts_df, bucket_minutes=args.bucket_minutes)
    saved_stats = save_stats_outputs(series, stats_results, processed_dir=processed_dir, reports_dir=reports_dir)
    saved_reports.extend(p for p in saved_stats if p.parent == reports_dir)
    print(format_stats_summary(stats_results))

    if not args.no_plots:
        print("\n=== 6. Generating visualizations ===")
        figures = generate_all_figures(
            attempts_df=attempts_df,
            bf_alerts=bf,
            sweep_df=sweep_df,
            series=series,
            stats_results=stats_results,
            figures_dir=reports_dir / "figures",
        )
        print(f"Generated {len(figures)} figure(s) in {reports_dir / 'figures'}")
        saved_reports.extend(figures)

    print("\n=== 7. Paper analytics (descriptive, diagnostic, predictive, prescriptive) ===")
    import sys
    old_argv = sys.argv
    try:
        sys.argv = [old_argv[0], "--attempts", str(processed_dir / "attempts.parquet"), "--reports-dir", str(reports_dir)]
        run_paper_analytics()
    finally:
        sys.argv = old_argv

    print("\nSaved reports:")
    for p in saved_reports:
        print(f"  - {p}")


if __name__ == "__main__":
    main()
