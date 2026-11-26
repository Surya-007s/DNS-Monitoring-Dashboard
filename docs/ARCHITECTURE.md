# Architecture

## Pipeline

```text
BIND9 query log ─┐
Zeek dns.log ────┼─> log_parser.py ──> normalised events (one row per query)
Zeek JSON ───────┤        │
CSV / CSV.gz ────┘        │
                          v
                   detectors.py (8 independent detectors)
                          │
                          v
                   risk.py (host risk, ATT&CK progression, incidents)
                          │
        ┌─────────────────┼─────────────────┬──────────────────┐
        v                 v                 v                  v
  dashboard.py      storage.py         export.py           api.py
  (Streamlit)       (Parquet+DuckDB)   (RPZ/SIEM/STIX)     (FastAPI)
        │                 │                 │                  │
        └─────────────────┴─────────────────┴──────────────────┘
                          │
                     triage.py (verdicts / allowlist)
```

Streaming (`streaming.py`) feeds the same `detectors.py` code from a file
follower or replay source, with a rolling window that bounds memory.

## Modules

| Module | Responsibility |
|---|---|
| `config.py` / `config.yaml` | Validated settings (Pydantic), allowlists, risk weights, API/storage/export options. Unknown keys are an error. |
| `common.py` | PSL-aware domain splitting (`tldextract`), entropy, Levenshtein, homoglyph normalisation, MITRE maps. |
| `log_parser.py` | Format detection, BIND query/query-errors join, Zeek vector answers, UTC timestamps, gzip, chunked CSV, schema validation. |
| `detectors.py` | DGA, tunnelling, beaconing, NXDOMAIN spike, typosquat v2, fast-flux, NRD, DoH watchlist; alert dedupe. |
| `dga_model.py` / `train_dga_model.py` | Optional scikit-learn character n-gram DGA classifier and training CLI. |
| `risk.py` | Reliability-weighted host risk, ATT&CK tactic progression, incidents, verdict suppression, executive summary. |
| `storage.py` | Parquet events/alerts, DuckDB views, paged queries, verdict table. |
| `enrichment.py` | Opt-in RDAP age/registrar with SQLite cache and rate limit; local threat-intel files. |
| `streaming.py` | File follower, replay, bounded windowed detector with stable-identity dedupe. |
| `export.py` | RPZ, blocklist, CEF, JSON-lines, Splunk HEC, Elastic bulk, STIX 2.1. |
| `api.py` | Read-only FastAPI endpoints with token authentication. |
| `evaluate.py` | Precision/recall/F1, Wilson intervals, multi-seed evaluation on synthetic ground truth. |
| `benchmark.py` | Stage timings and NFR-02 performance gate. |
| `dashboard.py` | Nine Streamlit pages, including Incidents, Triage, Exports and Live Status. |
| `triage.py` | CLI for listing alerts, recording verdicts and exporting an allowlist. |

## Data model

Every event is normalised to:

`timestamp` (naive UTC), `src_ip`, `query_name`, `query_type`, `response_code`,
`response_ip`, `response_ips` (list), `answer_ttls` (list), `ttl`,
`query_size_bytes`, `registrable_domain`, `subdomain`, `second_level_label`,
`domain_label`, `label_entropy`, `subdomain_entropy`, `subdomain_len`,
`domain_age_days`, `ground_truth_label`.

`ground_truth_label` is populated only by `log_generator.py`; detectors never
read it.

Alerts add `alert_id`, `fingerprint`, `severity_score`, `severity_label`,
`mitre_id`, `mitre_name`, `tactic`, `reason`, `evidence` (JSON).

## Risk model

```text
base          = max(severity × detector_reliability)
corroboration = min(cap, Σ corroboration_weight × reliability) for extra detectors
progression   = (distinct ATT&CK tactics − 1) × tactic_bonus
chain_bonus   = when Reconnaissance + Resource Development + C2 all appear
risk          = min(100, base + corroboration + progression + chain_bonus)
```

Reliability weights live in `config.yaml` (`risk.detector_reliability`) and are
intended to be replaced with held-out measurements from `evaluate.py`.

## Storage and scale

`storage.py` writes Parquet (zstd) and exposes DuckDB views, so the dashboard
and API can filter/paginate without loading the whole log into Python. For a
single-node deployment this is sufficient up to millions of events; beyond that,
partition the Parquet files by date and point DuckDB at the dataset.

## Security boundaries

- Offline by default: no outbound calls unless RDAP is explicitly enabled.
- Uploads are size-limited (`app.max_upload_mb`) and parsed in memory; the
  dashboard never writes an uploaded file to disk.
- The API requires a bearer token or `X-API-Key` unless anonymous access is
  explicitly enabled for a local demo.
- RPZ/blocklist export is gated on explicit analyst approval and always checks
  the allowlist.
- All log content is treated as untrusted data, never executed.
