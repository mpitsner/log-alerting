# Paper analytics results

Generated from `data/raw/SSH.log` via `src.run_pipeline`.

## Descriptive

- Active hours: **564**; mean **611**, median **50**, standard deviation **1060** guesses/hour.
- 95th percentile **2891**; maximum **5638**.
- Outliers (|z| > 2): **32** hours, holding **35.9%** of guesses.

## Diagnostic

| Measure | Result |
|---|---:|
| Log guesses vs. active addresses, Pearson r | 0.441 |
| Log guesses vs. accepted logins, Pearson r | 0.104 |
| Addresses with ≥10 guesses | 29.4% |
| Addresses trying ≥3 users | 24.9% |
| Both conditions (observed / independent expectation) | 18.4% / 7.3% |
| Monte Carlo peak (10,000 runs) | observed 5,638; largest simulated 736; p ≤ 0.00010 |

## Predictive

| Forecast | MSE |
|---|---:|
| AR(13) | 1.73 |
| Previous hour | 2.24 |
| Earlier-hour mean | 6.89 |

AR test R²: **0.668** across 104 hours.

Early warning: **153** test addresses; majority baseline accuracy **82.4%**.

| Classifier | Accuracy | Balanced accuracy | Precision | Recall |
|---|---:|---:|---:|---:|
| Decision Tree | 72.5% | 0.70 | 35.3% | 66.7% |
| Random Forest | 73.9% | 0.70 | 36.2% | 63.0% |

## Prescriptive rule search

| Incident budget/day | Rule | Incidents/day | Guess coverage | Address coverage |
|---:|---|---:|---:|---:|
| 5 | 35 failures / 1h | 4.9 | 93.5% | 6.5% |
| 10 | 14 failures / 15m | 9.2 | 94.3% | 10.4% |
| 20 | 8 failures / 15m | 19.7 | 95.3% | 14.2% |
| 50 | 5 failures / 1h | 48.7 | 96.8% | 57.8% |

The numbers in the paper are checked by `python -m src.verify_paper`, see `paper_check.md`.
