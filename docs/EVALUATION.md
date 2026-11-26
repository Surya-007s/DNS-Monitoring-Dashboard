# Evaluation report

## Scope and honesty statement

`evaluate.py` scores the detectors against `ground_truth_label`, a column that
**only** `log_generator.py` writes. Real captures have no labels, so this report
measures behaviour on the synthetic corpus, not production accuracy. The
thresholds in `config.yaml` were originally chosen while looking at this
generator, so the numbers below are optimistic. They are useful for regression
testing and for comparing detector versions on identical data.

## Dataset (seed 42)

| Item | Value |
|---|---|
| Events | 6,069 |
| Benign hosts | 22 |
| Injected scenarios | 8 |
| Alerts | 181 |
| Period | 18 hours |

## Per-scenario results

| Scenario | Unit | GT | Flagged | TP | FP | FN | Recall | Precision | F1 | 95% recall CI |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| DGA | (host, domain) | 186 | 159 | 159 | 0 | 27 | 0.85 | 1.00 | 0.92 | 0.80-0.90 |
| Tunnelling | (host, domain) | 1 | 2 | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 | 0.21-1.00 |
| Beaconing | (host, domain) | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 | 0.21-1.00 |
| NXDOMAIN flood | host | 1 | 2 | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 | 0.21-1.00 |
| Typosquat | (host, domain) | 5 | 5 | 5 | 0 | 0 | 1.00 | 1.00 | 1.00 | 0.57-1.00 |
| Fast-flux | (host, domain) | 1 | 1 | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 | 0.21-1.00 |
| Newly registered | (host, domain) | 1 | 10 | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 | 0.21-1.00 |
| DoH evasion | (host, domain) | 2 | 2 | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 | 0.34-1.00 |

Macro recall **0.981**, macro precision **1.00**, macro F1 **0.99**.
False-positive host rate: **0 / 22** purely benign hosts flagged.

The DGA misses are the generator's pronounceable families, whose label entropy
is close to English. That is the case the optional n-gram model targets.

## Multi-seed stability

```bash
python evaluate.py --seeds 42 7 99
```

| Seed | Alerts | Macro recall | Macro precision | Macro F1 | FP host rate |
|---:|---:|---:|---:|---:|---:|
| 42 | 181 | 0.981 | 1.00 | 0.99 | 0.0 |
| 7 | 168 | 0.982 | 1.00 | 0.99 | 0.0 |
| 99 | 188 | 0.982 | 1.00 | 0.99 | 0.0 |

Mean macro recall 0.982 (range 0.981-0.982), precision 1.00, FP rate 0.0.
This shows the result is not a single lucky draw. It does **not** make the
evaluation independent of the generator.

## Optional DGA model: pipeline check, not a deployment claim

A model trained on the demo corpus and evaluated on the seed-42 generator data
raises DGA recall from 0.85 to **1.00** (186/186) with 0 false positives and no
change to the other scenarios:

```bash
python train_dga_model.py --demo --seed 123 --out /tmp/dga_demo.joblib
python evaluate.py --ml-model /tmp/dga_demo.joblib
```

**Do not quote the 1.00 as a real-world gain.** The demo corpus is generated
from the same broad styles as the evaluation data, so the model has effectively
seen the test distribution. It proves the ML path is wired correctly and gives
an upper bound. A real gain must be measured with positives from public DGA
family corpora and negatives from a Tranco snapshot that do not overlap the
evaluation sample. The shipped default is `use_ml: true` with no model file, so
the heuristic runs unchanged until an operator supplies a vetted model.

## Method

- **Unit of analysis.** `(host, registrable domain)` pairs for most scenarios;
  host-level for NXDOMAIN spikes because that alert carries a sample of domains,
  not an exhaustive list.
- **Precision.** An alert on a *different labelled attack scenario* is not
  counted as a false positive. For example, the NRD detector correctly flags a
  newly registered DGA C2 domain; penalising it would be wrong. Only benign or
  unknown units count against precision.
- **False-positive hosts.** Hosts whose only ground-truth label is `benign` and
  that received at least one alert from any detector.
- **Confidence intervals.** Wilson score interval at 95%, which behaves better
  than the normal approximation for small counts.
- **Deduplication.** Alerts are deduplicated per (detector, host, domain) in a
  30-minute window before scoring.

## Why some rows have n=1

The generator injects one tunnelling, one beaconing, one fast-flux and one
NXDOMAIN-flood scenario per run. A single positive makes recall a coin flip
(0 or 1) and the confidence interval very wide (0.21-1.00). Treat those rows as
smoke tests, not estimates. Increasing `n` in the generator or adding recorded
fixtures is the next improvement.

## Tuning versus test protocol

The current thresholds were tuned before this report existed. For future
changes:

1. Split by **seed or capture day**, not by random rows (rows from the same
   host/domain are correlated).
2. Tune only on the training split.
3. Freeze thresholds, then run `evaluate.py` on the held-out split and record
   the numbers here.
4. Change one detector at a time and report the delta.
5. Keep a real, manually labelled sample of at least a few hundred pairs for
   the final decision; synthetic data cannot substitute for it.

## Evaluating real traffic

Real logs have no labels. Practical substitutes:

- Sample alerts and have an analyst label them; report precision with a Wilson
  interval and state the sampling method.
- Compare against known incidents (red-team exercises, threat-intel hits).
- Run in shadow mode next to existing controls and track overlap and unique
  findings.
- Track alert volume per host per day; a sudden rise usually means a threshold
  or allowlist problem, not a new campaign.

## Reproducing

```bash
python evaluate.py
python evaluate.py --json
python evaluate.py --seeds 42 7 99
python evaluate.py --ml-model /path/to/model.joblib
```
