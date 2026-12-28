from __future__ import annotations

from pathlib import Path

import polars as pl

from src.detect import find_brute_force, find_password_spraying


def sweep_rules(
    attempts_df: pl.DataFrame,
    bf_windows: list[str] | None = None,
    bf_thresholds: list[int] | None = None,
    spray_windows: list[str] | None = None,
    spray_min_users: list[int] | None = None,
) -> pl.DataFrame:
    """Evaluate window/threshold grids for brute force and password spraying."""
    bf_windows = bf_windows or ["1m", "5m", "15m"]
    bf_thresholds = bf_thresholds or [5, 10, 25, 50]
    spray_windows = spray_windows or ["15m", "1h"]
    spray_min_users = spray_min_users or [5, 10, 20]

    fails = attempts_df.filter(pl.col("outcome") == "failed")
    total_weight = float(fails["weight"].sum()) if not fails.is_empty() else 1.0

    if not fails.is_empty():
        span_days = max(
            (fails["ts"].max() - fails["ts"].min()).total_seconds() / 86400.0,
            1.0,
        )
    else:
        span_days = 1.0

    rows: list[dict[str, object]] = []

    for w in bf_windows:
        for t in bf_thresholds:
            alerts = find_brute_force(attempts_df, window=w, threshold=t)
            captured = float(alerts["weighted_tries"].sum()) if not alerts.is_empty() else 0.0
            rows.append({
                "rule_type": "brute_force",
                "window": w,
                "threshold": t,
                "total_alerts": alerts.height,
                "alerts_per_day": round(alerts.height / span_days, 2),
                "unique_ips": int(alerts["ip"].n_unique()) if not alerts.is_empty() else 0,
                "attempt_share": round(captured / total_weight, 4),
            })

    for w in spray_windows:
        for k in spray_min_users:
            alerts = find_password_spraying(attempts_df, window=w, min_users=k)
            captured = float(alerts["weighted_tries"].sum()) if not alerts.is_empty() else 0.0
            rows.append({
                "rule_type": "password_spraying",
                "window": w,
                "threshold": k,
                "total_alerts": alerts.height,
                "alerts_per_day": round(alerts.height / span_days, 2),
                "unique_ips": int(alerts["ip"].n_unique()) if not alerts.is_empty() else 0,
                "attempt_share": round(captured / total_weight, 4),
            })

    return pl.DataFrame(rows)


def sample_for_review(
    attempts_df: pl.DataFrame,
    alerts_df: pl.DataFrame,
    n: int = 10,
    seed: int = 42,
) -> tuple[pl.DataFrame, pl.DataFrame]:
    """Return a reproducible sample of flagged IPs and quiet (unflagged) IPs."""
    flagged_ips = set(alerts_df["ip"].to_list()) if not alerts_df.is_empty() else set()
    fails = attempts_df.filter(pl.col("outcome") == "failed")

    flagged_sample = (
        alerts_df.sample(n=min(n, alerts_df.height), seed=seed)
        if not alerts_df.is_empty()
        else pl.DataFrame()
    )
    quiet_pool = (
        fails.filter(~pl.col("ip").is_in(list(flagged_ips)))
        .group_by("ip")
        .agg(
            attempts=pl.len(),
            uniq_users=pl.col("user").n_unique(),
            weighted_tries=pl.col("weight").sum(),
        )
    )
    quiet_sample = (
        quiet_pool.sample(n=min(n, quiet_pool.height), seed=seed)
        if not quiet_pool.is_empty()
        else pl.DataFrame()
    )
    return flagged_sample, quiet_sample


def _format_span(first_ts, last_ts) -> str:
    if first_ts is None or last_ts is None:
        return "n/a"
    if first_ts.date() == last_ts.date():
        return f"{first_ts:%Y-%m-%d %H:%M}-{last_ts:%H:%M}"
    return f"{first_ts:%Y-%m-%d %H:%M} -> {last_ts:%Y-%m-%d %H:%M}"


def format_actionable_summary(
    attempts_df: pl.DataFrame,
    bf_alerts: pl.DataFrame,
    spray_alerts: pl.DataFrame,
    waves: pl.DataFrame,
    fta: pl.DataFrame,
    top_ips: int = 10,
    top_users: int = 5,
    max_accepted: int = 5,
) -> str:
    """Build an actionable plain-text summary of offenders, targets, logins, and alerts."""
    fails = attempts_df.filter(pl.col("outcome") == "failed")
    accepted = attempts_df.filter(pl.col("outcome") == "accepted").sort("ts")
    lines: list[str] = []

    if not attempts_df.is_empty():
        ts_min, ts_max = attempts_df["ts"].min(), attempts_df["ts"].max()
        hours = (ts_max - ts_min).total_seconds() / 3600.0
        uniq_fail_ips = int(fails["ip"].n_unique()) if not fails.is_empty() else 0
        uniq_fail_users = int(fails["user"].drop_nulls().n_unique()) if not fails.is_empty() else 0
        lines.append(
            f"Time window:   {ts_min:%Y-%m-%d %H:%M:%S} -> {ts_max:%Y-%m-%d %H:%M:%S} ({hours:.1f}h)"
        )
        lines.append(
            f"Failing scope: {uniq_fail_ips:,} unique IPs | {uniq_fail_users:,} unique usernames | "
            f"{accepted.height:,} accepted login(s)"
        )

    # Default detections with concrete highlights when alerts exist
    bf_ips = int(bf_alerts["ip"].n_unique()) if not bf_alerts.is_empty() else 0
    spray_ips = int(spray_alerts["ip"].n_unique()) if not spray_alerts.is_empty() else 0
    lines.append("")
    lines.append("Detections:")
    lines.append(
        f"  Brute force (5m, >=10):      {bf_alerts.height:,}"
        + (f" ({bf_ips:,} unique IPs)" if bf_ips else "")
    )
    lines.append(
        f"  Password spraying (15m, >=5): {spray_alerts.height:,}"
        + (f" ({spray_ips:,} unique IPs)" if spray_ips else "")
    )
    if not spray_alerts.is_empty():
        for row in spray_alerts.head(5).iter_rows(named=True):
            lines.append(
                f"    - {row['ip']} at {row['ts']:%Y-%m-%d %H:%M}: "
                f"{row['uniq_users']} users ({row['tries_per_user']:.1f} tries/user)"
            )
    lines.append(f"  Distributed waves (10m, >=5): {waves.height:,}")
    if not waves.is_empty():
        for row in waves.head(5).iter_rows(named=True):
            lines.append(
                f"    - user={row['user']!r} at {row['ts']:%Y-%m-%d %H:%M}: "
                f"{row['uniq_ips']} IPs ({row['weighted_tries']} weighted tries)"
            )
    lines.append(f"  Fail-then-accept (15m):       {fta.height:,}")
    if not fta.is_empty():
        for row in fta.head(5).iter_rows(named=True):
            lines.append(
                f"    - [HIGH] {row['ip']} -> user={row['accept_user']!r} ({row['auth_method']}) "
                f"at {row['accept_ts']:%Y-%m-%d %H:%M:%S} after {row['prior_weighted_tries']} prior tries"
            )

    if fails.is_empty():
        return "\n".join(lines)

    total_weight = float(fails["weight"].sum())
    accepted_ips = set(accepted["ip"].to_list()) if not accepted.is_empty() else set()
    bf_counts = (
        bf_alerts.group_by("ip").agg(bf_count=pl.len())
        if not bf_alerts.is_empty()
        else pl.DataFrame(schema={"ip": pl.String, "bf_count": pl.UInt32})
    )

    ip_summary = (
        fails.group_by("ip")
        .agg(
            attempts=pl.len(),
            weighted_tries=pl.col("weight").sum(),
            uniq_users=pl.col("user").drop_nulls().n_unique(),
            first_seen=pl.col("ts").min(),
            last_seen=pl.col("ts").max(),
        )
        .join(bf_counts, on="ip", how="left")
        .with_columns(pl.col("bf_count").fill_null(0))
        .sort("weighted_tries", descending=True)
        .head(top_ips)
    )

    ip_top_users = (
        fails.filter(pl.col("user").is_not_null())
        .group_by(["ip", "user"])
        .agg(tries=pl.col("weight").sum())
        .sort(["ip", "tries"], descending=[False, True])
        .group_by("ip")
        .agg(top_user=pl.col("user").first(), top_user_tries=pl.col("tries").first())
    )
    ip_summary = (
        ip_summary.join(ip_top_users, on="ip", how="left")
        .sort("weighted_tries", descending=True)
    )

    shown_share = float(ip_summary["weighted_tries"].sum()) / total_weight * 100
    ip_width = max(15, *(len(ip) for ip in ip_summary["ip"].to_list()))
    lines.append("")
    lines.append(
        f"Top offender IPs (showing {ip_summary.height} of {int(fails['ip'].n_unique())}, "
        f"{shown_share:.1f}% of failed tries):"
    )
    for rank, row in enumerate(ip_summary.iter_rows(named=True), start=1):
        share = row["weighted_tries"] / total_weight * 100
        top_u = row["top_user"]
        target = (
            f"top={top_u!r} ({row['top_user_tries']})"
            if top_u is not None
            else "top=<unknown>"
        )
        extra_users = f"+{row['uniq_users'] - 1} more" if row["uniq_users"] > 1 else "only"
        flags = " [ACCEPTED LOGIN]" if row["ip"] in accepted_ips else ""
        bf_label = f"BF:{row['bf_count']}" if row["bf_count"] else "BF:0"
        lines.append(
            f"  {rank:>2}. {row['ip']:<{ip_width}}  {row['weighted_tries']:>4} tries ({row['attempts']:>3} att, {share:>4.1f}%)  "
            f"{bf_label:<5}  {target} ({extra_users})  {_format_span(row['first_seen'], row['last_seen'])}{flags}"
        )

    # Top targeted usernames
    user_summary = (
        fails.filter(pl.col("user").is_not_null())
        .group_by("user")
        .agg(weighted_tries=pl.col("weight").sum(), uniq_ips=pl.col("ip").n_unique())
        .sort("weighted_tries", descending=True)
        .head(top_users)
    )
    null_user_tries = int(fails.filter(pl.col("user").is_null())["weight"].sum())
    if not user_summary.is_empty():
        lines.append("")
        lines.append("Top targeted usernames:")
        for row in user_summary.iter_rows(named=True):
            share = row["weighted_tries"] / total_weight * 100
            lines.append(
                f"  - {row['user']:<12}  {row['weighted_tries']:>4} tries ({share:>4.1f}%)  from {row['uniq_ips']} IP(s)"
            )
        if null_user_tries:
            lines.append(f"  - <unknown>     {null_user_tries:>4} tries ({null_user_tries / total_weight * 100:>4.1f}%)")

    # Accepted logins (always worth surfacing in an auth summary)
    if not accepted.is_empty():
        lines.append("")
        suffix = f" (showing first {max_accepted})" if accepted.height > max_accepted else ""
        lines.append(f"Accepted logins ({accepted.height}){suffix}:")
        for row in accepted.head(max_accepted).iter_rows(named=True):
            lines.append(
                f"  - {row['ts']:%Y-%m-%d %H:%M:%S}  {row['ip']:<15}  user={row['user']!r}  method={row['auth_method']}"
            )

    return "\n".join(lines)


def format_sweep_summary(sweep_df: pl.DataFrame) -> str:
    """Build a concise text summary of the rule sweep instead of printing every row."""
    if sweep_df.is_empty():
        return "No rules evaluated."

    lines: list[str] = []
    for rule_type in sweep_df["rule_type"].unique(maintain_order=True).to_list():
        sub = sweep_df.filter(pl.col("rule_type") == rule_type)
        active = sub.filter(pl.col("total_alerts") > 0)

        if active.is_empty():
            lines.append(f"{rule_type}: 0/{sub.height} rules triggered")
            continue

        min_alerts, max_alerts = int(active["total_alerts"].min()), int(active["total_alerts"].max())
        min_ips, max_ips = int(active["unique_ips"].min()), int(active["unique_ips"].max())
        min_cov, max_cov = float(active["attempt_share"].min()) * 100, float(active["attempt_share"].max()) * 100
        lines.append(
            f"{rule_type}: {active.height}/{sub.height} rules triggered | "
            f"alerts: {min_alerts}-{max_alerts} | IPs: {min_ips}-{max_ips} | "
            f"coverage: {min_cov:.1f}%-{max_cov:.1f}%"
        )

        tightest = active.sort(["total_alerts", "attempt_share"], descending=[False, True]).row(0, named=True)
        broadest = active.sort(["attempt_share", "total_alerts"], descending=[True, False]).row(0, named=True)
        lines.append(
            f"  fewest alerts:   {tightest['window']} >={tightest['threshold']} "
            f"({tightest['total_alerts']} alerts, {tightest['unique_ips']} IPs, {tightest['attempt_share'] * 100:.1f}% coverage)"
        )
        lines.append(
            f"  broadest cover:  {broadest['window']} >={broadest['threshold']} "
            f"({broadest['total_alerts']} alerts, {broadest['unique_ips']} IPs, {broadest['attempt_share'] * 100:.1f}% coverage)"
        )

    return "\n".join(lines)


def run_evaluation(
    attempts_path: str | Path = "data/processed/attempts.parquet",
    reports_dir: str | Path = "reports",
) -> pl.DataFrame:
    attempts_df = pl.read_parquet(attempts_path)
    out = Path(reports_dir)
    out.mkdir(parents=True, exist_ok=True)

    sweep_df = sweep_rules(attempts_df)
    sweep_path = out / "rule_sweep.csv"
    sweep_df.write_csv(sweep_path)
    print(format_sweep_summary(sweep_df))
    print(f"Full sweep ({sweep_df.height} rules) saved to {sweep_path}")
    return sweep_df


if __name__ == "__main__":
    run_evaluation()
