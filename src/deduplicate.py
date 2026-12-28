from __future__ import annotations

from pathlib import Path

import polars as pl

FAIL_EVENTS = ["failed_password", "invalid_user", "pam_auth_failure"]
ATTEMPT_COLS = [
    "ts", "ip", "port", "pid", "user", "invalid_user",
    "auth_method", "outcome", "lines_in_attempt", "weight",
]


def _merge_within_gap(failures: pl.DataFrame, merge_gap_seconds: int = 5) -> int:
    """Legacy 5-second merge count kept for Table II comparison."""
    if failures.is_empty():
        return 0
    return int(
        failures.sort(["ip", "pid", "ts"])
        .with_columns(
            (pl.col("ts").diff().over(["ip", "pid"]) > pl.duration(seconds=merge_gap_seconds))
            .fill_null(True)
            .alias("new_attempt")
        )
        .with_columns(pl.col("new_attempt").cum_sum().over(["ip", "pid"]).alias("attempt_id"))
        .select(["ip", "pid", "attempt_id"])
        .n_unique()
    )


def collapse_attempts(
    events_df: pl.DataFrame,
    gap_seconds: int = 120,
) -> tuple[pl.DataFrame, dict[str, float]]:
    """Turn raw OpenSSH failure messages into individual password guesses.

    Session-based method matching the paper (Section III.B):
      1. Lines with the same PID belong to one session; a new session starts
         after ``gap_seconds`` of silence (default 120s, handling PID reuse).
      2. Within a session, only ``failed_password`` lines count as guesses,
         each expanded by its ``repeat_count`` so every row is one guess.
      3. If a session contains no ``failed_password`` line, its
         ``pam_auth_failure`` lines are counted instead (fallback for PAM logs).

    Returns (attempts_df, metrics_dict).
    """
    valid = events_df.filter(
        pl.col("ts").is_not_null() & pl.col("ip").is_not_null()
    )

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
            pl.lit(1).cast(pl.Int64).alias("weight"),
        ])
    )

    failures = valid.filter(pl.col("event").is_in(FAIL_EVENTS))
    raw_failed_lines = int(failures["repeat_count"].sum()) if not failures.is_empty() else 0
    failed_password_lines = int(failures.filter(pl.col("event") == "failed_password").height) if not failures.is_empty() else 0
    merge_5s_count = _merge_within_gap(failures, merge_gap_seconds=5)

    if failures.is_empty():
        attempts_df = accepted.sort("ts")
    else:
        sessions = (
            failures.sort(["pid", "ts"], maintain_order=True)
            .with_columns(
                (pl.col("ts").diff().over("pid") > pl.duration(seconds=gap_seconds))
                .fill_null(True)
                .alias("new_session")
            )
            .with_columns(
                pl.col("new_session").cum_sum().over("pid").alias("session_id")
            )
        )
        has_fp = sessions.group_by(["pid", "session_id"]).agg(
            has_fp=(pl.col("event") == "failed_password").any()
        )
        kept_guesses = (
            sessions.join(has_fp, on=["pid", "session_id"], how="left")
            .filter(
                (pl.col("event") == "failed_password")
                | (~pl.col("has_fp") & (pl.col("event") == "pam_auth_failure"))
            )
            .with_columns(pl.int_ranges(0, pl.col("repeat_count")).alias("_rep"))
            .explode("_rep")
            .with_columns(
                pl.lit("failed").alias("outcome"),
                pl.lit(1).cast(pl.UInt32).alias("lines_in_attempt"),
                pl.lit(1).cast(pl.Int64).alias("weight"),
            )
            .select(ATTEMPT_COLS)
        )
        attempts_df = pl.concat([kept_guesses, accepted], how="vertical").sort("ts")

    failed_attempts = int(attempts_df.filter(pl.col("outcome") == "failed").height)
    inflation_ratio = (raw_failed_lines / failed_attempts) if failed_attempts else 0.0

    metrics = {
        "raw_failed_lines": raw_failed_lines,
        "failed_password_lines": failed_password_lines,
        "merge_5s_attempts": merge_5s_count,
        "failed_attempts": failed_attempts,
        "accepted_logins": int(accepted.height),
        "inflation_ratio": round(inflation_ratio, 3),
    }
    return attempts_df, metrics


def run_deduplicate(
    events_path: str | Path = "data/processed/SSH/events.parquet",
    output_path: str | Path = "data/processed/SSH/attempts.parquet",
    gap_seconds: int = 120,
) -> tuple[pl.DataFrame, dict[str, float]]:
    events_df = pl.read_parquet(events_path)
    attempts_df, metrics = collapse_attempts(events_df, gap_seconds=gap_seconds)

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    attempts_df.write_parquet(out)

    print(f"All failure messages:        {metrics['raw_failed_lines']:,}")
    print(f"Failed password lines only:  {metrics['failed_password_lines']:,}")
    print(f"Merge within 5s (legacy):    {metrics['merge_5s_attempts']:,}")
    print(f"Proposed session guesses:    {metrics['failed_attempts']:,}")
    print(f"Accepted logins:             {metrics['accepted_logins']:,}")
    print(f"Line-to-guess inflation:     {metrics['inflation_ratio']:.2f}x")
    return attempts_df, metrics


if __name__ == "__main__":
    run_deduplicate()
