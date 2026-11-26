# Scope of Work - DNS Security Monitoring Dashboard

## 1. Document Control

| Field | Value |
|---|---|
| Project | DNS Security Monitoring Dashboard |
| Repository | https://github.com/CyArt-Tech/DNS-Security-Monitoring-Dashboard |
| Owner | CyArt Tech LLP |
| Maintainer | @kishan-patel-cyart |
| Document version | 1.0 |
| Date | 2026-10-12 |
| Classification | Public |
| Licence | Apache License 2.0 |

## 2. Executive Summary

An explainable DNS threat-hunting tool that surfaces command-and-control, exfiltration and phishing infrastructure hidden in DNS traffic.

## 3. Business Objectives

- Detect DNS-borne threats that bypass perimeter controls
- Explain every detection and map it to MITRE ATT&CK
- Enable safe demonstration with synthetic data

## 4. Scope

### 4.1 In Scope

- Log parsing (BIND9, Zeek, CSV)
- Eight detectors
- Risk scoring
- Streamlit dashboard
- Synthetic generator and evaluation

### 4.2 Out of Scope

- Inline DNS blocking (RPZ)
- Live packet capture
- Commercial threat-intel feeds

## 5. Stakeholders & Roles

| Role | Responsibility |
|---|---|
| CyArt Tech LLP (Owner) | Product ownership, licensing, roadmap approval, release sign-off |
| @kishan-patel-cyart (Maintainer & Code Owner) | Technical direction, code review, merges, releases, security triage |
| Contributors | Feature development, bug fixes, documentation via reviewed pull requests |
| End users / adopters | Deployment in their own authorized environments, issue reporting, feedback |

## 6. Functional Requirements

| ID | Requirement | Status |
|---|---|---|
| FR-01 | Parse BIND9/Zeek/CSV DNS logs | Delivered |
| FR-02 | Run eight detectors | Delivered |
| FR-03 | Score and explain findings with MITRE mapping | Delivered |
| FR-04 | Dashboard visualisation | Delivered |
| FR-05 | Synthetic generator and accuracy evaluation | Delivered |
| FR-06 | WHOIS/RDAP enrichment | Delivered (opt-in, offline by default) |
| FR-07 | Streaming ingestion | Delivered (file follower/replay; Kafka stub) |
| FR-08 | RPZ export | Delivered (review-gated, allowlist-aware) |

## 7. Non-Functional Requirements

| ID | Category | Requirement |
|---|---|---|
| NFR-01 | Explainability | Every finding has a reason and technique |
| NFR-02 | Performance | Analyse 1M queries in under 60 s |
| NFR-03 | Privacy | Offline processing |
| NFR-04 | Quality | Detector accuracy measured by evaluate.py |

## 8. Solution Architecture

```text
 BIND9 / Zeek dns.log / Zeek JSON / CSV(.gz)
              |
              v
 log_parser.py  ->  normalised DataFrame
              |
              v
 detectors.py (8 detectors)  -- common.py (entropy, Levenshtein, PSL, MITRE maps)
              |
              v
 risk.py (host risk, incidents, verdicts)
              |
   +----------+-----------+-----------+-----------+
   v          v           v           v           v
 dashboard  storage.py  export.py   api.py      streaming.py
 (Streamlit) (Parquet+  (RPZ/SIEM/  (FastAPI)   (file/window)
              DuckDB)    STIX)
```

Configuration is loaded and validated by `config.py` from `config.yaml`.
```

| Layer | Technology |
|---|---|
| Language | Python 3.11+ |
| Analysis | pandas, NumPy, scikit-learn (optional DGA model) |
| Domain parsing | tldextract (offline PSL snapshot) |
| Storage | Parquet (pyarrow), DuckDB |
| API | FastAPI, Uvicorn |
| Dashboard | Streamlit, Matplotlib |

## 9. Deliverables

| # | Deliverable | Description | Status |
|---|---|---|---|
| 1 | Detection engine | Parser, detectors, risk scoring | Delivered |
| 2 | Dashboard | Streamlit UI | Delivered |
| 3 | Datasets | Synthetic generator and samples | Delivered |
| 4 | Documentation | README, Scope of Work, architecture, parsers, privacy, model card, runbook, integrations, evaluation | Delivered |
| 5 | Unit tests & CI | 90 pytest tests, Hypothesis fuzzing, GitHub Actions on Python 3.11/3.12 | Delivered |
| 6 | Storage & API | Parquet + DuckDB store, read-only FastAPI service | Delivered |
| 7 | Response integrations | RPZ, blocklist, CEF, JSON-lines, Splunk, Elastic, STIX 2.1 | Delivered |
| 8 | Enrichment | Offline by default; opt-in RDAP and local intel files | Delivered |

## 10. Phased Roadmap

### Phase 1 - Detection (Delivered)

- Eight detectors, scoring, dashboard

### Phase 2 - Enrichment (Delivered)

- WHOIS/RDAP and threat-intel lookups (opt-in, offline by default)
- pytest suite and CI

### Phase 3 - Enterprise (Delivered, with limits)

- Streaming from Zeek and file replay; Kafka adapter stub
- RPZ/blocklist export (review-gated)
- SIEM integrations (Splunk, Elastic, CEF, STIX)

### Phase 4 - Operational hardening (Next)

- Real-capture validation and labelled fixtures
- Retention/partitioning jobs
- Production Kafka consumer with checkpointing

## 11. Acceptance Criteria

- Each synthetic attack scenario is detected with its documented technique
- Benign traffic yields minimal false positives in evaluate.py

## 12. Assumptions & Dependencies

- Logs include query name, type, response code and client

## 13. Risks & Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Misuse against unauthorized targets | Legal / reputational | Responsible-use notice in README and SECURITY.md; defensive-only design |
| Dependency vulnerabilities | Supply-chain compromise | Pinned dependencies in `requirements.txt`; `pip-audit` run before releases and documented in SECURITY.md |
| Limited maintainer bandwidth | Slow issue resolution | CODEOWNERS review, issue templates, clear contribution guide |

## 14. Compliance & Framework Alignment

| Framework / Standard | Alignment |
|---|---|
| MITRE ATT&CK | T1071.004, T1568.001, T1568.002, T1590.002, T1583.001 |
| NIST CSF 2.0 | DE.CM Continuous monitoring |
| CIS Controls v8 | 9.2 Use DNS filtering services, 13 Network monitoring |

> Alignment indicates the design intent and coverage of the project. It is not a formal certification or audit attestation.

## 15. Governance & Change Control

- All changes are made through pull requests reviewed by the code owner (`.github/CODEOWNERS`).
- `main` is the release branch; releases are tagged using Semantic Versioning (`vMAJOR.MINOR.PATCH`).
- Scope changes are proposed through a GitHub issue labelled `scope-change` and approved by CyArt Tech LLP.
- Security issues follow the private disclosure process in [SECURITY.md](SECURITY.md).

## 16. Licensing & Intellectual Property

- Copyright 2026 CyArt Tech LLP. Released under the Apache License 2.0.
- Redistribution and derivative works must retain the `LICENSE` and `NOTICE` files and credit CyArt Tech LLP.
- The CyArt name and logos are not licensed for use (Apache-2.0, Section 6).
