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

## Paper mismatch checklist

| Paper claim | Recomputed | Status / note |
|---|---:|---|
| Failed password guesses | 344631 | Matches — expanded Failed password repeat counts. Paper: 344631. |
| Failing source addresses | 1008 | Matches — distinct failing IP denominator. Paper: 1008. |
| Hourly observations | 564 | Matches — active dates, retaining quiet hours within each date. Paper: 564. |
| AR order | 13 | Matches — chronological validation selection. Paper: 13. |
| AR test hours | 104 | Matches — last chronological split. Paper: 104. |
| Early-warning test addresses | 153 | Matches — addresses with three guesses, time split. Paper: 153. |
| 10/day rule threshold | 14 | Matches — 15-minute window and ≥90% guess coverage. Paper: 14. |
| 20/day address coverage | 14.2% | Matches — paper rounds to 14.2%. Paper: 14.2%. |

### Detection and six-guess checks

| Paper claim | Fresh result | Status |
|---|---:|---|
| Table V brute force incidents / IPs | 492 / 130 | Matches |
| Table V password spraying alerts / IPs | 234 / 99 | Matches |
| Table V distributed waves | 14 | Matches |
| Table V fail-then-accept alerts / IPs | 25 / 8 | Matches |
| Exactly six failures per address | 370 / 1,008 (36.7%) | Matches (paper rounds to 37%) |
| Exactly-six addresses with all six in one PID session | 359 / 370 | Matches |
| 15m threshold 6: address coverage | 562 / 1,008 (55.8%) | Matches |
| 15m threshold 7: address coverage | 149 / 1,008 (14.8%) | Matches |
| 15m threshold 5: guess coverage / incidents per day | 96.7% / 44.4 | Matches |
| 15m threshold 50: guess coverage | 92.9% | Matches |
| Rule budget up to 5: 35 / 60m | 93.5% guesses, 6.5% addresses | Matches |
| Rule budget up to 10: 14 / 15m | 94.3% guesses, 10.4% addresses | Matches |
| Rule budget up to 20: 8 / 15m | 95.3% guesses, 14.2% addresses | Matches |
| Rule budget up to 50: 5 / 60m | 96.8% guesses, 57.8% addresses | Matches |

The old reports can disagree because they were generated before the 120-second default was applied. Regenerate with `python -m src.run_pipeline --no-plots` before using report files. The threshold-seven fall is consistent with the 370 exactly-six addresses, but threshold coverage counts any address with at least one qualifying fixed 15-minute bucket, not only addresses whose lifetime total exceeds the threshold.
