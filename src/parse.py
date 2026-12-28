from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

import polars as pl

# Base syslog prefix: "Dec 10 06:55:46 LabSZ sshd[24200]: <msg>" or "Jun 14 15:16:01 combo sshd(pam_unix)[19939]: <msg>"
SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd(?:\(pam_unix\))?\[(?P<pid>\d+)\]:\s+(?P<msg>.*)$"
)

# Ordered message patterns for OpenSSH
MSG_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "failed_password",
        re.compile(
            r"^Failed password for (?P<invalid>invalid user )?(?P<user>.+?)\s+"
            r"from (?P<ip>\S+) port (?P<port>\d+)"
        ),
    ),
    (
        "accepted",
        re.compile(
            r"^Accepted (?P<auth_method>\S+) for (?P<user>.+?)\s+"
            r"from (?P<ip>\S+) port (?P<port>\d+)"
        ),
    ),
    (
        "invalid_user",
        re.compile(
            r"^Invalid user (?P<user>.*?)\s+from (?P<ip>\S+)(?:\s+port (?P<port>\d+))?"
        ),
    ),
    (
        "preauth_close",
        re.compile(
            r"^(?:Connection closed|Disconnected) (?:by|from) (?:(?:authenticating|invalid) user (?P<user>.*?)\s+)?"
            r"(?P<ip>\S+)(?:\s+port (?P<port>\d+))?.*\[preauth\]"
        ),
    ),
    (
        "pam_auth_failure",
        re.compile(
            r"^(?:pam_unix\(sshd:auth\): )?authentication failure;.*?"
            r"rhost=(?P<ip>\S+)(?:\s+user=(?P<user>\S+))?"
        ),
    ),
    (
        "disconnect",
        re.compile(
            r"^Received disconnect from (?P<ip>\S+)(?:\s+port (?P<port>\d+))?:.*?"
        ),
    ),
    (
        "repeated",
        re.compile(r"^message repeated (?P<repeat>\d+) times:\s+\[\s*(?P<inner>.*)\s*\]$"),
    ),
]

MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# Used to group unparsed lines into rough templates
IP_MASK_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
NUM_MASK_RE = re.compile(r"\b\d+\b")


def _match_message(msg: str) -> tuple[str, dict[str, object]]:
    """Match an sshd message body against ordered OpenSSH patterns."""
    for event_type, pattern in MSG_PATTERNS:
        m = pattern.search(msg)
        if not m:
            continue

        d = m.groupdict()

        # Unwrap "message repeated N times: [ ... ]" and preserve the repeat count
        if event_type == "repeated":
            inner_event, inner_fields = _match_message(d["inner"])
            inner_fields["repeat_count"] = int(d["repeat"])
            return inner_event, inner_fields

        port_val = d.get("port")
        return event_type, {
            "user": d.get("user") or None,
            "invalid_user": bool(d.get("invalid")) or event_type == "invalid_user",
            "auth_method": d.get("auth_method"),
            "ip": d.get("ip"),
            "port": int(port_val) if port_val else None,
            "repeat_count": 1,
        }

    return "unparsed", {
        "user": None,
        "invalid_user": False,
        "auth_method": None,
        "ip": None,
        "port": None,
        "repeat_count": 1,
    }


def parse_line(line: str) -> dict[str, object]:
    """Parse a single raw OpenSSH syslog line."""
    raw = line.rstrip("\r\n")
    m = SYSLOG_RE.match(raw)
    if not m:
        return {
            "month": None,
            "day": None,
            "time_str": None,
            "host": None,
            "pid": None,
            "event": "unparsed",
            "user": None,
            "invalid_user": False,
            "auth_method": None,
            "ip": None,
            "port": None,
            "repeat_count": 1,
            "msg": raw,
            "raw_line": raw,
        }

    meta = m.groupdict()
    event, fields = _match_message(meta["msg"])
    return {
        "month": MONTH_MAP.get(meta["mon"]),
        "day": int(meta["day"]),
        "time_str": meta["time"],
        "host": meta["host"],
        "pid": int(meta["pid"]),
        "event": event,
        **fields,
        "msg": meta["msg"],
        "raw_line": raw,
    }


def assign_timestamps(rows: list[dict[str, object]], anchor_year: int) -> list[dict[str, object]]:
    """Build UTC datetimes from syslog month/day/time, bumping year on Dec -> Jan rollover."""
    current_year = anchor_year
    prev_month: int | None = None

    for r in rows:
        mon = r["month"]
        day = r["day"]
        time_str = r["time_str"]
        if mon is None or day is None or time_str is None:
            r["ts"] = None
            continue

        if prev_month == 12 and mon == 1:
            current_year += 1
        prev_month = mon

        hh, mm, ss = (int(x) for x in str(time_str).split(":"))
        r["ts"] = datetime(current_year, int(mon), int(day), hh, mm, ss)

    return rows


def summarize_unparsed(unparsed_df: pl.DataFrame, top_n: int = 10) -> pl.DataFrame:
    """Mask IPs and numbers in unmatched sshd messages to rank missing templates."""
    if unparsed_df.is_empty():
        return pl.DataFrame(schema={"template": pl.String, "count": pl.UInt32})

    text_col = "msg" if "msg" in unparsed_df.columns else "raw_line"
    return (
        unparsed_df.select(text_col)
        .with_columns(
            pl.col(text_col)
            .str.replace_all(IP_MASK_RE.pattern, "<IP>")
            .str.replace_all(NUM_MASK_RE.pattern, "<NUM>")
            .alias("template")
        )
        .group_by("template")
        .len("count")
        .sort("count", descending=True)
        .head(top_n)
    )


ROW_SCHEMA: dict[str, pl.DataType | type[pl.DataType]] = {
    "month": pl.Int64,
    "day": pl.Int64,
    "time_str": pl.String,
    "host": pl.String,
    "pid": pl.Int64,
    "event": pl.String,
    "user": pl.String,
    "invalid_user": pl.Boolean,
    "auth_method": pl.String,
    "ip": pl.String,
    "port": pl.Int64,
    "repeat_count": pl.Int64,
    "msg": pl.String,
    "raw_line": pl.String,
    "ts": pl.Datetime,
}


def parse_openssh_log(
    input_path: str | Path,
    output_dir: str | Path = "data/processed",
    anchor_year: int = 2016,
) -> tuple[pl.DataFrame, pl.DataFrame]:
    """Parse an OpenSSH log file and save events.parquet + unparsed.parquet."""
    input_path = Path(input_path)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    with input_path.open("r", encoding="utf-8", errors="replace") as f:
        rows = [parse_line(line) for line in f if line.strip()]

    rows = assign_timestamps(rows, anchor_year=anchor_year)

    df_all = pl.DataFrame(rows, schema=ROW_SCHEMA)
    unparsed_raw = df_all.filter(pl.col("event") == "unparsed")
    df = df_all.drop(["month", "day", "time_str", "msg"])

    events_df = df.filter(pl.col("event") != "unparsed")
    unparsed_df = df.filter(pl.col("event") == "unparsed")

    events_df.write_parquet(out / "events.parquet")
    unparsed_df.write_parquet(out / "unparsed.parquet")

    total = df.height
    unparsed_pct = (unparsed_df.height / total * 100) if total else 0.0
    print(f"Total lines:    {total:,}")
    print(f"Parsed events:  {events_df.height:,}")
    print(f"Unparsed lines: {unparsed_df.height:,} ({unparsed_pct:.2f}%)")

    if not unparsed_raw.is_empty():
        print("\nTop unparsed templates:")
        print(summarize_unparsed(unparsed_raw, top_n=10))

    return events_df, unparsed_df


if __name__ == "__main__":
    parse_openssh_log("data/raw/SSH.log", "data/processed/SSH", anchor_year=2016)
