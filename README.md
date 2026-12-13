<div align="center">

# DNS Security Monitoring Dashboard

**Detect DGA, tunnelling, beaconing, fast-flux and typosquatting in DNS logs - scored, explained and mapped to MITRE ATT&CK.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Stack](https://img.shields.io/badge/Python-3.11%2B-blue)
![Status](https://img.shields.io/badge/status-2.0-orange)
[![Security Policy](https://img.shields.io/badge/security-policy-red)](SECURITY.md)

An open-source project by **[CyArt Tech LLP](https://github.com/CyArt-Tech)**

</div>

---

## Table of Contents

- [Overview](#overview)
- [Key Features](#key-features)
- [Architecture](#architecture)
- [Technology Stack](#technology-stack)
- [Getting Started](#getting-started)
- [Configuration](#configuration)
- [Usage](#usage)
- [API](#api)
- [Docker](#docker)
- [Testing and Evaluation](#testing-and-evaluation)
- [Project Structure](#project-structure)
- [Documentation](#documentation)
- [Security & Responsible Use](#security--responsible-use)
- [Known Limitations](#known-limitations)
- [Roadmap & Scope](#roadmap--scope)
- [Contributing](#contributing)
- [License & Attribution](#license--attribution)
- [Maintainers](#maintainers)

---

## Overview

DNS Security Monitoring Dashboard analyses DNS query logs and flags malicious
patterns with eight detectors: DGA malware, DNS tunnelling, C2 beaconing,
subdomain enumeration, typosquat phishing, fast-flux C2, encrypted-DNS (DoH)
evasion and newly registered domains. Every finding is scored, explained and
mapped to a MITRE ATT&CK technique.

Version 2.0 adds parser correctness fixes, a configuration layer, typosquat v2,
a reliability-weighted risk model, per-host incidents, analyst triage, Parquet +
DuckDB storage, streaming ingestion, response exports (RPZ/SIEM/STIX), a
read-only API and a pytest/CI suite.

**Who it is for:** Threat hunters, SOC analysts, network defenders and DNS
administrators.

## Key Features

### Detectors

- **DGA** - entropy, label shape, NXDOMAIN behaviour and an optional character
  n-gram classifier (T1568.002)
- **DNS tunnelling** - long high-entropy subdomains, TXT/NULL, volume and
  uniqueness (T1071.004)
- **C2 beaconing** - vectorised interval analysis with coefficient of variation
  (T1071.004)
- **Fast-flux** - distinct answer IPs and short TTLs, using every Zeek answer
  (T1568.001)
- **DoH evasion** - watchlist of public encrypted-DNS endpoints (T1071.004)
- **Subdomain recon** - NXDOMAIN spikes per host and window (T1590.002)
- **Typosquatting v2** - label-level edit distance, homoglyph, combosquat and
  TLD-swap matches with allowlists (T1583.001)
- **Newly registered domains** - RDAP age when enrichment is enabled; unknown
  age never alerts

### Analysis and operations

- Reliability-weighted host risk with ATT&CK tactic progression
- Per-host incidents grouped by a quiet gap, with chronological timelines
- Analyst verdicts (true positive / false positive / suppress) and next-run
  allowlists
- Domain Detail that finds every alert for a registrable domain, including
  beaconing and NXDOMAIN alerts
- Executive summary generated from the data
- Parquet + DuckDB store with paged queries for large logs
- Streaming file follower / replay with a bounded window
- Response exports: RPZ, blocklist, CEF, JSON-lines, Splunk HEC, Elastic bulk,
  STIX 2.1
- Read-only FastAPI service with token authentication
- Offline by default; no telemetry

### Data and quality

- BIND9, Zeek TSV, Zeek JSON and CSV parsers, including gzip
- Synthetic generator with benign traffic and 8 attack scenarios
- Precision / recall / F1 with Wilson confidence intervals and multi-seed
  evaluation
- 90 pytest tests, Hypothesis fuzzing, 85% core coverage and a CI performance gate
- 1M queries end to end in about 10 seconds on the reference machine

## Architecture

```text
 BIND9 / Zeek dns.log / Zeek JSON / CSV(.gz)
                  |
                  v
          log_parser.py  ->  normalised events
                  |
                  v
          detectors.py (8 detectors)
                  |
                  v
          risk.py (host risk, incidents, verdicts)
                  |
     +------------+-------------+-------------+
     v            v             v             v
 dashboard.py  storage.py   export.py      api.py
 (Streamlit)   (Parquet+    (RPZ/SIEM/     (FastAPI)
                DuckDB)      STIX)
     |            |             |             |
     +------------+-------------+-------------+
                  |
              triage.py (verdicts / allowlist)

 streaming.py -> same detectors, rolling window
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the module map, data
model and risk formula.

## Technology Stack

| Layer | Technology |
|---|---|
| Language | Python 3.11+ (CI on 3.11 and 3.12) |
| Analysis | pandas, NumPy, scikit-learn (optional DGA model) |
| Domain parsing | tldextract (offline PSL snapshot) |
| Dashboard | Streamlit, Matplotlib |
| Storage | Parquet (pyarrow), DuckDB |
| API | FastAPI, Uvicorn |
| Tests / CI | pytest, Hypothesis, GitHub Actions |

## Getting Started

### Prerequisites

- Python 3.11 or newer
- pip

### Installation

```bash
git clone https://github.com/CyArt-Tech/DNS-Security-Monitoring-Dashboard.git
cd DNS-Security-Monitoring-Dashboard
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

For development and tests:

```bash
pip install -r requirements-dev.txt
```

### Run the dashboard

```bash
# optional: regenerate the synthetic demo dataset
python log_generator.py --output data/dns_log_synthetic.csv --hours 18

streamlit run dashboard.py      # http://localhost:8501
```

The dashboard opens on the bundled synthetic data. Use the sidebar to upload a
BIND/Zeek/CSV log (size-limited by `app.max_upload_mb`) or switch back to the
demo data.

## Configuration

All thresholds and allowlists live in [`config.yaml`](config.yaml) and are
validated by `config.py` (Pydantic). Unknown keys are an error, so a typo fails
fast instead of silently using a default.

```yaml
detectors:
  dga:
    score_threshold: 45.0
    use_ml: true
  beaconing:
    cv_threshold: 0.20

allowlists:
  domains: [google.com, paypal.com, ...]
  brands: [google.com, paypal.com, ...]
  known_pollers: [time.windows.com, ...]

risk:
  detector_reliability: {dga: 0.90, tunneling: 0.95, ...}
  incident_gap_minutes: 30.0

enrichment:
  offline: true          # no network calls by default
  virustotal:
    enabled: false       # opt-in; set VT_API_KEY in the environment
  geoip:
    enabled: false       # opt-in; point at a local MaxMind .mmdb
```

Point the app at another file with `DNSMON_CONFIG=/path/to/config.yaml`.

### Optional threat intelligence (VirusTotal)

The **Domain Detail** page can show VirusTotal reputation, engine verdicts,
categories and related-IP intelligence. It is **off by default** and never
replaces the eight local detectors.

```bash
# Windows (PowerShell)
$env:VT_API_KEY = "your-key"
# Linux / macOS
export VT_API_KEY="your-key"
```

Then set `enrichment.virustotal.enabled: true` in `config.yaml`. The client:

* reads the key **only** from the environment (never committed or logged);
* caches responses in `.cache/virustotal.sqlite` (TTL `cache_ttl_hours`);
* throttles to `rate_limit_per_minute` (VirusTotal's public tier is 4/min);
* supports domain **and** IP lookups on VirusTotal API v3;
* shows an explicit *"VirusTotal integration not connected"* state otherwise.

Missing intelligence is treated as **unknown**, never as clean or malicious, so
no new false positives are introduced. See
[`docs/THREAT_INTEL.md`](docs/THREAT_INTEL.md) for privacy notes and the full
field reference.

GeoIP is similarly opt-in and only reads a **local** MaxMind database
(`maxminddb` package); no web geo-location service is contacted.

## Usage

### Analyse a real log into the store

```bash
python storage.py --input /var/log/named/query.log --format bind --out data/store
```

Then query the store through the API or inspect it with DuckDB. `storage.py`
writes `events.parquet`, `alerts.parquet` and `dnsmon.duckdb`.

### Triage from the command line

```bash
python triage.py list --severity Critical
python triage.py show ALT-0007
python triage.py verdict ALT-0007 --verdict false_positive --note "known CDN"
python triage.py allowlist --out allowlist.txt
```

### Export a response

```bash
# RPZ requires explicit approval and checks the allowlist
python export.py --input data/store/alerts.parquet --format rpz \
  --min-score 80 --approve --out out/dnsmon.rpz

python export.py --input data/store/alerts.parquet --format cef --out out/dnsmon.cef
```

See [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md) for Splunk, Elastic, STIX and
the API.

### Stream or replay

```bash
python streaming.py --input sample_logs/bind_sample.log --format bind --window 60
```

The window bounds memory; batch and streaming produce the same entity-level
alerts on the same data.

### Evaluate detectors

```bash
python evaluate.py                  # per-scenario recall/precision/F1
python evaluate.py --seeds 42 7 99  # multi-seed summary
python benchmark.py --rows 1000000 --materialise --gate 60
```

## API

```bash
export DNSMON_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export DNSMON_STORE=data/store
uvicorn api:app --host 0.0.0.0 --port 8000
```

```bash
curl -H "Authorization: Bearer $DNSMON_API_TOKEN" \
  "http://localhost:8000/alerts?severity=Critical&limit=20"
```

Endpoints: `/health` (public), `/alerts`, `/alerts/{id}`, `/hosts`,
`/incidents`, `/stats`, `/verdicts`. Filtering supports `severity`, `detector`,
`host`, `domain`, `since` and `until`; pagination uses `limit`/`offset`.
Anonymous access is off by default.

## Docker

```bash
docker compose up --build
# dashboard: http://localhost:8501
# API:       http://localhost:8000
```

Set `DNSMON_API_TOKEN` in a local `.env` file for the API service. The compose
file mounts `./data` and `./.cache` so the store and RDAP cache persist.

## Testing and Evaluation

```bash
python -m pytest -q          # 90 tests
python -m pytest -q --cov    # coverage gate (80%)
python evaluate.py           # synthetic ground-truth metrics
python benchmark.py --rows 1000000 --materialise --gate 60
```

CI runs the suite on Python 3.11 and 3.12, checks that configuration loads,
smoke-tests the store/export pipeline and enforces the 60-second performance
gate at 100k rows. See [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

Reference metrics on the bundled synthetic data (seed 42):

| Scenario | Recall | Precision | F1 |
|---|---:|---:|---:|
| DGA | 0.85 | 1.00 | 0.92 |
| Tunnelling | 1.00 | 1.00 | 1.00 |
| Beaconing | 1.00 | 1.00 | 1.00 |
| NXDOMAIN flood | 1.00 | 1.00 | 1.00 |
| Typosquat | 1.00 | 1.00 | 1.00 |
| Fast-flux | 1.00 | 1.00 | 1.00 |
| Newly registered | 1.00 | 1.00 | 1.00 |
| DoH evasion | 1.00 | 1.00 | 1.00 |

Macro recall 0.981, macro precision 1.00, macro F1 0.99, and 0 of 22 purely
benign hosts flagged. These are synthetic results; validate thresholds on real
captures before relying on them.

## Project Structure

```text
DNS-Security-Monitoring-Dashboard/
├── config.py / config.yaml   # validated settings and allowlists
├── common.py                 # PSL splitting, entropy, MITRE maps
├── log_parser.py             # BIND / Zeek / CSV parsing and validation
├── detectors.py              # eight detectors and dedupe
├── dga_model.py              # optional character n-gram classifier
├── train_dga_model.py        # training CLI
├── risk.py                   # host risk, incidents, verdicts
├── storage.py                # Parquet + DuckDB store
├── enrichment.py             # opt-in RDAP and local intel
├── streaming.py              # file follower, replay, windowed detection
├── export.py                 # RPZ, blocklist, CEF, JSON, Splunk, Elastic, STIX
├── api.py                    # read-only FastAPI service
├── dashboard.py              # Streamlit UI (9 pages)
├── triage.py                 # CLI triage
├── evaluate.py / benchmark.py
├── tests/                    # pytest suite
├── docs/                     # architecture, parsers, model card, runbook, ...
├── data/, sample_logs/
├── Dockerfile / docker-compose.yml
└── .github/workflows/ci.yml
```

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) - pipeline, modules, data model
- [`docs/PARSERS.md`](docs/PARSERS.md) - formats, BIND join, Zeek answers, validation
- [`docs/MODEL_CARD.md`](docs/MODEL_CARD.md) - optional DGA classifier
- [`docs/PRIVACY.md`](docs/PRIVACY.md) - exactly what leaves the network
- [`docs/RUNBOOK.md`](docs/RUNBOOK.md) - daily flow, triage, troubleshooting
- [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md) - RPZ, SIEM, API
- [`docs/BENCHMARK.md`](docs/BENCHMARK.md) - performance method and results
- [`docs/EVALUATION.md`](docs/EVALUATION.md) - accuracy results and tuning protocol
- [`docs/CHANGELOG.md`](docs/CHANGELOG.md) - 2.0.0 changes
- [`docs/RELEASE_REPORT.md`](docs/RELEASE_REPORT.md) - findings closure and residual risks

## Security & Responsible Use

- Analysis is fully offline by default; no DNS or WHOIS/RDAP lookups are made
  unless `enrichment.offline` is explicitly set to `false`.
- Uploaded files are parsed in memory, never written to disk, and size-limited.
- The API requires a token unless anonymous access is explicitly enabled.
- RPZ/blocklist export is review-gated and allowlist-aware.
- This software is intended for **defensive security, education, and authorized
  testing only**. Use it only on systems and data you own or are explicitly
  permitted to assess.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Known Limitations

- Streaming is single-process and window-bounded; Kafka is an adapter stub.
- The bundled dataset is synthetic. Thresholds and the demo DGA model must be
  validated on real captures before production use.
- Newly-registered-domain detection needs an RDAP feed or an internal source of
  `domain_age_days` for real data.
- No automatic retention/deletion of stores or caches; operators must apply
  their own policy.
- The API is read-only; verdict writes go through the CLI or dashboard.
- Do not expose the dashboard or API directly to the internet without TLS and
  a reverse proxy.

## Roadmap & Scope

The full scope of work, including functional and non-functional requirements,
deliverables, phased roadmap, and acceptance criteria, is documented in
**[SCOPE_OF_WORK.md](SCOPE_OF_WORK.md)**.

## Contributing

Contributions are welcome.

1. Fork the repository and create a feature branch (`git checkout -b feature/my-change`).
2. Keep changes focused; add or update tests for any behaviour change.
3. Make sure the test suite passes locally.
4. Open a pull request describing **what** changed and **why**. All pull requests are reviewed by the code owners (see [`.github/CODEOWNERS`](.github/CODEOWNERS)).

By submitting a contribution you agree that it is licensed under the Apache License 2.0 (Section 5 of the License).

## License & Attribution

Copyright 2026 **CyArt Tech LLP**. Licensed under the **[Apache License, Version 2.0](LICENSE)**.

You are free to use, modify, and integrate this project into your own work, including commercial products, **provided that you give proper credit**:

- Keep the [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE) files (or their contents) in any redistribution.
- Keep existing copyright and attribution notices in source files.
- State clearly in your documentation, "About" page, or credits:

  > DNS Security Monitoring Dashboard by CyArt Tech LLP - https://github.com/CyArt-Tech/DNS-Security-Monitoring-Dashboard

- Mark any files you modified as changed.
- The **CyArt** name and logos are **not** licensed for use. You may not present a fork or derivative as an official CyArt Tech LLP product.

## Maintainers

| Role | Name |
|---|---|
| Owner | **CyArt Tech LLP** |
| Maintainer & Code Owner | [@kishan-patel-cyart](https://github.com/kishan-patel-cyart) |

---

<div align="center">
<sub>Built and maintained by <a href="https://github.com/CyArt-Tech">CyArt Tech LLP</a> - securing what matters.</sub>
</div>
