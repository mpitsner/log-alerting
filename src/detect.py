from __future__ import annotations

import re

import polars as pl

_DURATION_RE = re.compile(r"^(?P<val>\d+)(?P<unit>[smhd])$")


def _window_to_duration(window: str) -> pl.Expr:
    """Convert a Polars duration string like '5m' or '1h' into a pl.duration expression."""
    m = _DURATION_RE.match(window.strip())
    if not m:
        raise ValueError(f"Unsupported window duration: {window!r}")
    val = int(m.group("val"))
    unit = m.group("unit")
    if unit == "s":
        return pl.duration(seconds=val)
    if unit == "m":
        return pl.duration(minutes=val)
    if unit == "h":
        return pl.duration(hours=val)
    return pl.duration(days=val)


def merge_alert_incidents(
    alerts_df: pl.DataFrame,
    group_cols: list[str],
    window: str,
) -> pl.DataFrame:
    """Merge consecutive/adjacent alert buckets for the same entity into single incidents."""
    if alerts_df.is_empty():
        return pl.DataFrame()

    max_gap = _window_to_duration(window)
    has_seen = "first_seen" in alerts_df.columns and "last_seen" in alerts_df.columns
    start_expr = pl.col("first_seen").min() if has_seen else pl.col("ts").min()
    end_expr = pl.col("last_seen").max() if has_seen else pl.col("ts").max()

    aggs: list[pl.Expr] = [
        start_expr.alias("start_ts"),
        end_expr.alias("end_ts"),
        pl.len().alias("buckets"),
        pl.col("attempts").sum().alias("attempts"),
        pl.col("weighted_tries").sum().alias("weighted_tries"),
    ]
    if "uniq_users" in alerts_df.columns:
        aggs.append(pl.col("uniq_users").max().alias("max_uniq_users"))

    return (
        alerts_df.sort([*group_cols, "ts"])
        .with_columns(
            (
                (pl.col("ts").diff().over(group_cols) > max_gap)
                .fill_null(True)
            ).alias("new_incident")
        )
        .with_columns(
            pl.col("new_incident").cum_sum().over(group_cols).alias("incident_id")
        )
        .group_by([*group_cols, "incident_id"])
        .agg(aggs)
        .with_columns(
            ((pl.col("end_ts") - pl.col("start_ts")).dt.total_seconds() / 60.0)
            .round(2)
            .alias("duration_minutes")
        )
        .drop("incident_id")
        .sort("attempts", descending=True)
    )


def _failed_only(attempts_df: pl.DataFrame) -> pl.DataFrame:
    return attempts_df.filter(pl.col("outcome") == "failed").sort("ts")


def find_brute_force(
    attempts_df: pl.DataFrame,
    window: str = "5m",
    threshold: int = 10,
) -> pl.DataFrame:
    """Single IP hammering the same username inside a time window."""
    fails = _failed_only(attempts_df).filter(pl.col("user").is_not_null())
    if fails.is_empty():
        return pl.DataFrame()

    return (
        fails.group_by_dynamic("ts", every=window, group_by=["ip", "user"])
        .agg(
            attempts=pl.len(),
            weighted_tries=pl.col("weight").sum(),
            first_seen=pl.col("ts").min(),
            last_seen=pl.col("ts").max(),
        )
        .filter(pl.col("attempts") >= threshold)
        .sort("attempts", descending=True)
    )


def find_password_spraying(
    attempts_df: pl.DataFrame,
    window: str = "15m",
    min_users: int = 5,
    max_tries_per_user: float = 3.0,
) -> pl.DataFrame:
    """Single IP trying many distinct usernames with low tries per account."""
    fails = _failed_only(attempts_df).filter(pl.col("user").is_not_null())
    if fails.is_empty():
        return pl.DataFrame()

    return (
        fails.group_by_dynamic("ts", every=window, group_by="ip")
        .agg(
            attempts=pl.len(),
            weighted_tries=pl.col("weight").sum(),
            uniq_users=pl.col("user").n_unique(),
        )
        .with_columns(
            (pl.col("attempts") / pl.col("uniq_users")).alias("tries_per_user")
        )
        .filter(
            (pl.col("uniq_users") >= min_users)
            & (pl.col("tries_per_user") <= max_tries_per_user)
        )
        .sort("uniq_users", descending=True)
    )


def find_distributed_waves(
    attempts_df: pl.DataFrame,
    window: str = "10m",
    min_ips: int = 5,
) -> pl.DataFrame:
    """Many distinct IPs failing against the same username in the same window."""
    fails = _failed_only(attempts_df).filter(pl.col("user").is_not_null())
    if fails.is_empty():
        return pl.DataFrame()

    return (
        fails.group_by_dynamic("ts", every=window, group_by="user")
        .agg(
            uniq_ips=pl.col("ip").n_unique(),
            weighted_tries=pl.col("weight").sum(),
        )
        .filter(pl.col("uniq_ips") >= min_ips)
        .sort("uniq_ips", descending=True)
    )


def find_fail_then_accept(
    attempts_df: pl.DataFrame,
    lookback_minutes: int = 15,
) -> pl.DataFrame:
    """Accepted logins preceded by failed attempts from the same IP within lookback."""
    accepted = attempts_df.filter(pl.col("outcome") == "accepted").select([
        pl.col("ts").alias("accept_ts"),
        "ip",
        pl.col("user").alias("accept_user"),
        "auth_method",
    ])
    fails = _failed_only(attempts_df).select([
        pl.col("ts").alias("fail_ts"),
        "ip",
        pl.col("weight"),
    ])

    if accepted.is_empty() or fails.is_empty():
        return pl.DataFrame()

    return (
        accepted.join(fails, on="ip", how="inner")
        .filter(
            (pl.col("fail_ts") <= pl.col("accept_ts"))
            & (pl.col("accept_ts") - pl.col("fail_ts") <= pl.duration(minutes=lookback_minutes))
        )
        .group_by(["accept_ts", "ip", "accept_user", "auth_method"])
        .agg(
            prior_fail_attempts=pl.len(),
            prior_weighted_tries=pl.col("weight").sum(),
            first_fail_ts=pl.col("fail_ts").min(),
        )
        .sort("prior_weighted_tries", descending=True)
    )
