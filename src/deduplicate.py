from __future__ import annotations

from pathlib import Path

import polars as pl

FAIL_EVENTS = ["failed_password", "invalid_user", "preauth_close", "pam_auth_failure"]


def collapse_attempts(
    events_df: pl.DataFrame,
    gap_seconds: int = 5,
) -> tuple[pl.DataFrame, dict[str, float]]:
    """Collapse multi-line OpenSSH failure bursts into attempt-level rows.

    Returns (attempts_df, metrics_dict).
    """
    valid = events_df.filter(
        pl.col("ts").is_not_null() & pl.col("ip").is_not_null()
    )

    # Separate accepted logins so they never merge into a failed attempt
    accepted = (
        valid.filter(pl.col("event") == "accepted")
        .select([
            pl.col("ts"),
            pl.col("ip"),
            pl.col("port"),
            pl.col("pid"),
            pl.col("user"),
            pl.col("invalid_user"),
            pl.col("auth_method"),
            pl.lit("accepted").alias("outcome"),
            pl.lit(1).cast(pl.UInt32).alias("lines_in_attempt"),
            pl.col("repeat_count").cast(pl.Int64).alias("weight"),
        ])
    )

    failures = valid.filter(pl.col("event").is_in(FAIL_EVENTS))
    raw_failed_lines = int(failures["repeat_count"].sum()) if not failures.is_empty() else 0

    if failures.is_empty():
        attempts_df = accepted.sort("ts")
    else:
        grouped_failures = (
            failures.sort(["ip", "pid", "ts"])
            .with_columns(
                (
                    (pl.col("ts").diff().over(["ip", "pid"]) > pl.duration(seconds=gap_seconds))
                    .fill_null(True)
                ).alias("new_attempt")
            )
            .with_columns(
                pl.col("new_attempt").cum_sum().over(["ip", "pid"]).alias("attempt_id")
            )
            .group_by(["ip", "pid", "attempt_id"])
            .agg(
                ts=pl.col("ts").min(),
                port=pl.col("port").drop_nulls().first(),
                user=pl.col("user").drop_nulls().first(),
                invalid_user=pl.col("invalid_user").any(),
                auth_method=pl.col("auth_method").drop_nulls().first(),
                lines_in_attempt=pl.len(),
                weight=pl.col("repeat_count").sum().cast(pl.Int64),
            )
            .with_columns(pl.lit("failed").alias("outcome"))
            .select([
                "ts", "ip", "port", "pid", "user", "invalid_user",
                "auth_method", "outcome", "lines_in_attempt", "weight",
            ])
        )
        attempts_df = pl.concat([grouped_failures, accepted], how="vertical").sort("ts")

    failed_attempts = int(attempts_df.filter(pl.col("outcome") == "failed").height)
    inflation_ratio = (raw_failed_lines / failed_attempts) if failed_attempts else 0.0

    metrics = {
        "raw_failed_lines": raw_failed_lines,
        "failed_attempts": failed_attempts,
        "accepted_logins": int(accepted.height),
        "inflation_ratio": round(inflation_ratio, 3),
    }
    return attempts_df, metrics


def run_deduplicate(
    events_path: str | Path = "data/processed/events.parquet",
    output_path: str | Path = "data/processed/attempts.parquet",
    gap_seconds: int = 5,
) -> tuple[pl.DataFrame, dict[str, float]]:
    events_df = pl.read_parquet(events_path)
    attempts_df, metrics = collapse_attempts(events_df, gap_seconds=gap_seconds)

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    attempts_df.write_parquet(out)

    print(f"Raw failed lines (weighted): {metrics['raw_failed_lines']:,}")
    print(f"Collapsed failed attempts:   {metrics['failed_attempts']:,}")
    print(f"Accepted logins:             {metrics['accepted_logins']:,}")
    print(f"Line-to-attempt inflation:   {metrics['inflation_ratio']:.2f}x")
    return attempts_df, metrics


if __name__ == "__main__":
    run_deduplicate()
