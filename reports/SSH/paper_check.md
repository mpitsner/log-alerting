# Check of the numbers in the paper

93 of 93 numbers match.

| Place | Claim | Paper | Recalculated | Result |
|---|---|---:|---:|---|
| Table I | log lines | 655,147 | 655,147 | ok |
| Table I | failed guesses (pipeline) | 344,631 | 344,631 | ok |
| Section III.B | failed guesses (raw file, separate count) | 344,631 | 344,631 | ok |
| Table I | source addresses | 1,008 | 1,008 | ok |
| Table I | usernames | 1,747 | 1,747 | ok |
| Table I | accepted logins | 182 | 182 | ok |
| Section III.B | guesses from repeated messages | 184,011 | 184,011 | ok |
| Table II | all failure messages | 514,282 | 514,282 | ok |
| Table II | Failed password lines only | 197,587 | 197,587 | ok |
| Table II | merge within 5 s | 194,647 | 194,647 | ok |
| Section III.B | guesses with 30 s of silence | 344,631 | 344,631 | ok |
| Section III.B | guesses with 60 s of silence | 344,631 | 344,631 | ok |
| Section III.B | guesses with 300 s of silence | 344,631 | 344,631 | ok |
| Section III.B | guesses with 600 s of silence | 344,631 | 344,631 | ok |
| Fig. 2 | guesses on the busiest day | 77,389 | 77,389 | ok |
| Table IV | hours | 564 | 564 | ok |
| Table IV | mean | 611 | 611 | ok |
| Table IV | median | 50 | 50 | ok |
| Table IV | std | 1,060 | 1,060 | ok |
| Table IV | p95 | 2,891 | 2,891 | ok |
| Table IV | max | 5,638 | 5,638 | ok |
| Table IV | outlier_hours | 32 | 32 | ok |
| Table IV | mean_without_outliers | 415 | 415 | ok |
| Table IV | std_without_outliers | 697 | 697 | ok |
| Fig. 3 | share of top address (%) | 25 | 25 | ok |
| Fig. 3 | share of top 10 (%) | 75 | 75 | ok |
| Section IV.A | guesses for root (%) | 94 | 94 | ok |
| Table V | brute-force incidents | 492 | 492 | ok |
| Table V | brute-force addresses | 130 | 130 | ok |
| Table V | spraying alerts | 234 | 234 | ok |
| Table V | spraying addresses | 99 | 99 | ok |
| Section IV.A | spraying addresses without brute force | 63 | 63 | ok |
| Table V | distributed alerts | 14 | 14 | ok |
| Table V | fail-then-accept alerts | 25 | 25 | ok |
| Section IV.A | largest number of earlier failures | 5 | 5 | ok |
| Section IV.A | accepted logins from brute-force addresses | 0 | 0 | ok |
| Fig. 4 | r guesses/addresses, log | 0.44 | 0.44 | ok |
| Section IV.B | r guesses/addresses, no log | 0.03 | 0.03 | ok |
| Fig. 4 | r guesses/logins, log | 0.10 | 0.10 | ok |
| Section IV.B | p_a (%) | 29.4 | 29.4 | ok |
| Section IV.B | p_b (%) | 24.9 | 24.9 | ok |
| Section IV.B | p_and (%) | 18.4 | 18.4 | ok |
| Section IV.B | p_and_if_independent (%) | 7.3 | 7.3 | ok |
| Section IV.B | largest simulated peak | 736 | 736 | ok |
| Section IV.B | addresses with exactly six guesses | 370 | 370 | ok |
| Section IV.B | of these in one connection | 359 | 359 | ok |
| Section IV.D | addresses lost from 6 to 7 | 413 | 413 | ok |
| Section IV.D | of these with exactly six guesses | 357 | 357 | ok |
| Section IV.D | other lost addresses | 56 | 56 | ok |
| Section IV.D | of these with a multiple of six | 46 | 46 | ok |
| Section V.A | login addresses hit by the rule at 6 | 0 | 0 | ok |
| Section V.A | login addresses hit by the rule at 5 | 1 | 1 | ok |
| Table VI | MSE average | 6.89 | 6.89 | ok |
| Table VI | MSE last hour | 2.24 | 2.24 | ok |
| Table VI | MSE AR model | 1.73 | 1.73 | ok |
| Table VI | AR order | 13 | 13 | ok |
| Table VII | accuracy always no (%) | 82 | 82 | ok |
| Table VII | decision tree accuracy (%) | 73 | 73 | ok |
| Table VII | decision tree balanced accuracy | 0.70 | 0.70 | ok |
| Table VII | decision tree precision (%) | 35 | 35 | ok |
| Table VII | decision tree recall (%) | 67 | 67 | ok |
| Table VII | random forest accuracy (%) | 74 | 74 | ok |
| Table VII | random forest balanced accuracy | 0.70 | 0.70 | ok |
| Table VII | random forest precision (%) | 36 | 36 | ok |
| Table VII | random forest recall (%) | 63 | 63 | ok |
| Fig. 6 | incidents per day at 5 | 48.1 | 48.1 | ok |
| Fig. 6 | guess coverage at 5 (%) | 96.7 | 96.7 | ok |
| Fig. 6 | address coverage at 5 (%) | 57.5 | 57.5 | ok |
| Fig. 6 | incidents per day at 6 | 44.4 | 44.4 | ok |
| Fig. 6 | guess coverage at 6 (%) | 96.5 | 96.5 | ok |
| Fig. 6 | address coverage at 6 (%) | 55.8 | 55.8 | ok |
| Fig. 6 | incidents per day at 7 | 23.0 | 23.0 | ok |
| Fig. 6 | guess coverage at 7 (%) | 95.5 | 95.5 | ok |
| Fig. 6 | address coverage at 7 (%) | 14.8 | 14.8 | ok |
| Fig. 6 | incidents per day at 50 | 4.1 | 4.1 | ok |
| Fig. 6 | guess coverage at 50 (%) | 92.9 | 92.9 | ok |
| Fig. 6 | address coverage at 50 (%) | 5.7 | 5.7 | ok |
| Table VIII | budget 5: window (min) | 60 | 60 | ok |
| Table VIII | budget 5: threshold | 35 | 35 | ok |
| Table VIII | budget 5: guesses (%) | 93.5 | 93.5 | ok |
| Table VIII | budget 5: addresses (%) | 6.5 | 6.5 | ok |
| Table VIII | budget 10: window (min) | 15 | 15 | ok |
| Table VIII | budget 10: threshold | 14 | 14 | ok |
| Table VIII | budget 10: guesses (%) | 94.3 | 94.3 | ok |
| Table VIII | budget 10: addresses (%) | 10.4 | 10.4 | ok |
| Table VIII | budget 20: window (min) | 15 | 15 | ok |
| Table VIII | budget 20: threshold | 8 | 8 | ok |
| Table VIII | budget 20: guesses (%) | 95.3 | 95.3 | ok |
| Table VIII | budget 20: addresses (%) | 14.2 | 14.2 | ok |
| Table VIII | budget 50: window (min) | 60 | 60 | ok |
| Table VIII | budget 50: threshold | 5 | 5 | ok |
| Table VIII | budget 50: guesses (%) | 96.8 | 96.8 | ok |
| Table VIII | budget 50: addresses (%) | 57.8 | 57.8 | ok |
