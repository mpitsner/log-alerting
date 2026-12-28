# SSH Log Alerting & Statistical Analysis Pipeline

A modular Python pipeline for parsing raw SSH authentication logs (`OpenSSH` and `sshd(pam_unix)` syslog formats), deduplicating multi-line retry bursts, detecting attack patterns, tuning alert thresholds, running statistical/probability modeling, and generating diagnostic plots.

## Project structure

```text
data/raw/
  OpenSSH_2k.log          # Sample OpenSSH syslog (2,000 lines)
  Linux_2k.log            # Sample Linux syslog incl. sshd(pam_unix) (2,000 lines)
src/
  __init__.py
  parse.py                # Regex syslog parser with explicit Polars schema & template summary
  deduplicate.py          # Collapses multi-line failure bursts into attempt-level rows
  detect.py               # Brute force, password spraying, distributed waves, fail-then-accept
  evaluate.py             # Rule threshold grid search + actionable console summaries
  stats_model.py          # Descriptive stats, rolling mean, SPC Z-scores, Poisson, Monte Carlo, AND/OR risk
  visualize.py            # Headless Matplotlib chart generator (5 PNG figures)
  run_pipeline.py         # End-to-end CLI entrypoint
reports/
  OpenSSH_2k/             # Generated CSVs, stats_summary.json, and figures/
  Linux_2k/               # Generated CSVs, stats_summary.json, and figures/
```

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Outputs are written per input filename stem (`data/processed/<log_stem>/` and `reports/<log_stem>/`), so running multiple logs will not overwrite previous results:

```bash
# Default input (data/raw/OpenSSH_2k.log)
python -m src.run_pipeline

# Linux syslog
python -m src.run_pipeline --input data/raw/Linux_2k.log
```

Optional flags:
- `--anchor-year 2016` — starting year for syslog timestamps (rolls over on `Dec -> Jan`)
- `--gap-seconds 5` — max time gap to merge multi-line retries for the same `(ip, port, pid)`
- `--bucket-minutes N` — override auto-selected time-series bucket width (`1m` / `15m` / `60m`)
- `--processed-dir PATH` / `--reports-dir PATH` — override output directories
- `--no-plots` — skip generating PNG figures

## Outputs (per dataset)

- **Reports (`reports/<log_stem>/`)**:
  - `brute_force_alerts.csv` (plus `password_spraying_alerts.csv`, `distributed_waves.csv`, `fail_then_accept.csv` when non-empty)
  - `rule_sweep.csv` — alert volume, unique IPs, and attempt coverage across window/threshold combinations
  - `spc_anomalies.csv` — time buckets exceeding `mean + 3σ`
  - `stats_summary.json` — descriptive stats, dispersion ratio (`Var/Mean`), Poisson fit, Monte Carlo results, and `AND`/`OR` IP risk probabilities
- **Figures (`reports/<log_stem>/figures/`)**:
  1. `01_attack_timeline.png` — failed tries timeline, rolling mean, `μ + 3σ` control limit, anomalies, accepted logins
  2. `02_distribution_poisson.png` — full log-scale histogram & zoomed empirical vs. Poisson PMF
  3. `03_offender_risk_scatter.png` — per-IP risk profile with `AND`/`OR` threshold quadrants
  4. `04_rule_sweep_tradeoff.png` — alert volume vs. failed-attempt coverage tradeoff
  5. `05_monte_carlo_peak.png` — simulated quiet-baseline peak distribution vs. observed peak
