# Log Anomaly ML

Machine-learning detection for SSH and web server logs, built on top of my
[security-log-pipeline](https://github.com/arxan99/security-log-pipeline) and measured against its hand-written,
MITRE ATT&CK-mapped rules.

Rules catch the attacks someone thought to write a rule for. This project asks two questions:

1. Can a **supervised model (XGBoost)** catch known attack types that slip under rule thresholds, such as slow scanners?
2. Can an **unsupervised anomaly model (LOF)**, trained only on normal traffic, flag an attack type that **never appeared in
   training**?

## Results

Test day: 1,172 five-minute windows (1,091 normal, 81 attack). Trained on the four previous days.

| Detector | Recall (attack windows caught) | Precision | False alarms |
| --- | --- | --- | --- |
| Rules (security-log-pipeline) | 34.6% | 100% | 0 |
| Isolation Forest (unsupervised) | 58.0% | 82.5% | 10 |
| LOF (unsupervised) | 65.4% | 84.1% | 10 |
| XGBoost (supervised) | 72.8% | 100% | 0 |
| **XGBoost + LOF** | **93.8%** | **88.4%** | **10** |

Recall by attack type on the test day:

| Attack | Rules | XGBoost | LOF | XGBoost + LOF |
| --- | --- | --- | --- | --- |
| Web scanning (fast and low-and-slow) | 2.9% | 91.4% | 28.6% | 94.3% |
| SQL injection / XSS | 100% | 100% | 100% | 100% |
| Credential stuffing | 100% | 100% | 100% | 100% |
| SSH brute force | 100% | 100% | 100% | 100% |
| Password spraying | 100% | 100% | 100% | 100% |
| **Data exfiltration (not in training data)** | 0% | 0% | **84.2%** | 84.2% |

**Across four generated datasets** (`python -m lad.benchmark`), XGBoost + LOF caught 93–100% of attack windows
(mean 96.6%), against 35–53% for the rules, with 6–13 false alarms per day out of about 1,090 normal windows. LOF caught
71–100% of the unseen exfiltration windows. Full numbers: [`results/benchmark.json`](results/benchmark.json).

What the numbers show:

- **Rules are precise but narrow.** Most scanning windows come from slow scanners that send a few requests every
  5 minutes. They never cross the rule's 20-errors-in-5-minutes threshold. XGBoost learns the pattern instead (all 4xx,
  many distinct paths, scripted timing).
- **The supervised model is blind to new attacks.** Exfiltration (a stolen session paging through an export API) returns
  HTTP 200 on every request, so it looks fine to rules and to XGBoost. LOF flags it because the volume and repetition are
  unlike anything in normal traffic.
- **The two models cover each other.** The combination keeps XGBoost's coverage of known attacks and adds LOF's coverage
  of unknown ones. The cost is about 1 false alarm per 100 normal windows. That budget is set explicitly (see below).

The most important XGBoost features were the largest response size, failed SSH logins, the share of 4xx responses, the
share of 5xx responses and the average time between requests.

## How it works

```
access.log ─┐                        ┌─► XGBoost ──────── known attack patterns ─┐
            ├─► slp parsers ─► 5-min ┤                                           ├─► flagged windows
auth.log  ──┘   (normalised   windows├─► LOF (web) ┐                             │
                 events)     per IP  └─► LOF (SSH) ┴─ unlike normal traffic ─────┘
```

1. **Parsing.** Logs go through `slp.parsers` from security-log-pipeline. The ML layer reads the same normalised events
   as the rule engine.
2. **Features.** Events are grouped per source IP into 5-minute windows. Each window gets 24 features, for example:
   request count, distinct paths, share of 4xx/5xx/401/404 responses, logins attempted, suspicious characters after double
   URL decoding (`'`, `<script`, `../`, `UNION SELECT`), path length and entropy, bytes sent, failed and invalid-user SSH
   logins, distinct accounts tried, and time between events. See [`lad/features.py`](lad/features.py).
3. **XGBoost** is trained on labelled windows from the training days, with class weighting for the rare attack class.
4. **Anomaly detection, one model per source.** A single anomaly model over web and SSH windows together performed
   badly: it rated a staff member's SSH password typo as about as unusual as a 40 MB data export. Fitting separate models
   for web and SSH windows fixed this. Each model is trained only on windows known to be normal. Its alert threshold is
   set so 0.5% of normal training windows would be flagged, which makes the false-alarm budget an explicit setting. LOF
   beat Isolation Forest, so the combined detector uses LOF.
5. **Evaluation** is split by time, not at random: earlier days train, the last day tests. This mirrors how a detector
   is used in practice and avoids leaking an attack's windows into both sets.

## Data

[`lad/generate.py`](lad/generate.py) generates seeded synthetic logs in the real Apache/Nginx combined and sshd formats.
Each day has:

- About 700 browsing sessions, logins with occasional typos, legitimate report exports and uptime-monitor bots.
- Staff SSH logins from office IPs.
- Planted attacks: fast and slow web scanning, SQL injection and XSS, credential stuffing, SSH brute force and password
  spraying.
- On the test day only: data exfiltration.

Labels (attack type, IP, start and end) go to `labels.csv`.

Synthetic data is the main limitation: real traffic is messier, and the scores above are higher than you would see on a
real network. The value here is the pipeline and the comparison between methods. Every number can be reproduced with
the commands below.

## Quick start

```bash
pip install -e ".[dev]"            # also installs security-log-pipeline from GitHub

python -m lad.generate data        # 5 days of logs + labels.csv
python -m lad.train data results   # trains, evaluates, writes results/metrics.json and results/model.joblib
python -m lad.benchmark results/benchmark.json   # repeats over 4 seeds

# score any access/auth log with the trained models
python -m lad.score results/model.joblib data/access-2026-11-06.log data/auth-2026-11-06.log --top 10
```

## Project layout

```
lad/generate.py    seeded synthetic web + SSH logs with labelled attacks
lad/features.py    slp parsing -> per-IP 5-minute windows -> 24 features
lad/anomaly.py     per-source novelty detection (LOF or Isolation Forest) with a false-alarm budget
lad/train.py       trains XGBoost and the anomaly models, runs slp's rules, compares all detectors
lad/benchmark.py   repeats the experiment across seeds
lad/score.py       scores new log files and explains each flag
tests/             feature unit tests and an end-to-end test
```

## Tests

```bash
pytest -q
```

CI runs lint, tests on Python 3.10 and 3.12, and a full train-and-evaluate run.

## Next steps

- Evaluate on public labelled data such as CIC-IDS2017 web logs.
- Explain individual flags with SHAP values.
- Score windows as a stream (tail logs, or read from Kafka) instead of in daily batches.
- Feed flagged windows back into security-log-pipeline as alerts, so one report covers rules and ML.
