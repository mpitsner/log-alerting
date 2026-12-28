# SSH Brute Force Alert Analysis

This repository implements the analysis in *Choosing Alert Thresholds for SSH Brute-Force Attacks: A Data Analytics Study of a Real Server Log*. The project uses one dataset throughout: `data/raw/SSH.log` (Loghub OpenSSH, 655,147 lines).

## Setup and run

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m src.run_pipeline
```

The pipeline uses the December 2016 timestamp anchor and the paper's 120-second PID session boundary. It writes intermediate Parquet files to `data/processed/SSH/` and reports to `reports/SSH/`. The `--input` option exists for tooling compatibility; the supported project dataset is `data/raw/SSH.log`.

Each pipeline run also recalculates the values reported in the paper, writes `reports/SSH/paper_check.md`, and exits with an error if a checked value differs. To run that check separately after generating reports, use `python -m src.verify_paper`.

To skip image generation:

```bash
python -m src.run_pipeline --no-plots
```

## Analysis implemented

- **Parsing and guess reconstruction:** recognizes OpenSSH failure and acceptance messages, expands `message repeated N times`, groups failures by process ID and 120-second silence boundaries, and uses PAM failures as a fallback in sessions without `Failed password` records.
- **Detection:** fixed-window brute force, password spraying, distributed waves, and fail-then-accept rules. Adjacent brute-force buckets are merged into incidents.
- **Evaluation:** sweeps brute-force windows and thresholds, measuring incident volume, failed-guess coverage, and address coverage.
- **Descriptive analytics:** hourly failed-guess distribution, z-score outliers, and address concentration.
- **Diagnostic analytics:** hourly Pearson correlations, address-level joint probabilities, and a seeded 10,000-run Poisson peak simulation.
- **Predictive analytics:** chronological autoregressive forecasting and decision-tree/random-forest early warning after three guesses.
- **Prescriptive analytics:** exhaustive window/threshold search (1, 5, 15, 30, and 60 minutes; thresholds 3–100), maximizing address coverage subject to incident budgets and at least 90% guess coverage.

## Outputs

`reports/SSH/` contains rule alert CSVs, `brute_force_incidents.csv`, `rule_sweep.csv`, `spc_anomalies.csv`, `stats_summary.json`, `analytics.json`, `paper_analytics.md`, `paper_check.md`, `rule_grid.csv`, and `hourly.csv`. The general diagnostic figures are written under `reports/SSH/figures/`.

The six figures used in the paper are generated on every normal pipeline run under `reports/SSH/paper_figures/`:

1. `fig1_workflow.png` — analysis workflow
2. `fig2_daily.png` — failed guesses per day
3. `fig3_concentration.png` — concentration of guesses by source address
4. `fig4_correlation.png` — correlations between hourly measures
5. `fig5_forecast.png` — actual and AR-predicted hourly guesses
6. `fig6_threshold.png` — incident volume and coverage by threshold

`python -m src.run_pipeline --no-plots` still parses the log, computes detections, sweeps, statistics, and paper analytics, and writes their CSV, JSON, Markdown, and Parquet outputs. It skips both sets of PNG figures: the general diagnostics in `reports/SSH/figures/` and the six paper figures in `reports/SSH/paper_figures/`.

`data/processed/SSH/` contains `events.parquet`, `unparsed.parquet`, `attempts.parquet`, and the time series.
