# Changelog

## 2.0.0 - 2026-11-25

Implements the 11-week improvement proposal against review findings F1-F10.

### Parser correctness (F1-F4)

- BIND `queries` and `query-errors` lines are joined into one event within a
  configurable window, so failed lookups no longer double the query count or
  distort beacon intervals.
- Zeek parsing keeps every answer IP and TTL (`response_ips`, `answer_ttls`);
  fast-flux uses the full answer set.
- Zeek epoch timestamps are converted as UTC, matching BIND and CSV.
- Domain splitting uses the Public Suffix List (`tldextract`) with an offline
  snapshot and an expanded multi-part suffix fallback (`gov.in`, `nic.in`,
  `ac.in`, `edu.in`, `co.in`, `com.sg`, `co.kr`, `com.pk`, ...).
- gzip input, Zeek JSON lines, chunked CSV and schema validation added.

### Detection quality (F5-F6)

- Configuration moved to validated `config.yaml` + Pydantic models; unknown
  keys fail fast.
- Typosquat v2 compares second-level labels, normalises homoglyphs, and
  distinguishes edit-distance, homoglyph, combosquat and TLD-swap matches.
- Benign lookalike allowlist and popular-domain allowlist remove the previous
  false positives (`case.com`, `phase.com`, `apply.com`, ...).
- Optional character n-gram DGA classifier with training CLI and model card.
- Beaconing is vectorised; known legitimate pollers are excluded.
- Alerts are deduplicated per (detector, host, domain) inside a time window.

### Risk, triage and dashboard (F7, F8, F10)

- Reliability-weighted host risk with ATT&CK tactic progression and a
  recon + resource-development + C2 chain bonus.
- Per-host incidents grouped by a quiet gap, with timelines.
- Analyst verdicts (true positive / false positive / suppress) stored in
  DuckDB, applied on the next run and exportable as an allowlist.
- Domain Detail matches on the registrable domain derived from every stored
  query name, fixing missing beacon/NXDOMAIN alerts.
- Cache keys use file + config hashes instead of hashing whole DataFrames.
- Uploads are parsed in memory, never written to disk, and size-limited.
- New pages: Incidents, Triage, Exports.

### Evaluation (F9)

- Precision, recall, F1, confusion counts and Wilson confidence intervals.
- Multi-seed evaluation including held-out seeds.
- False positives are measured on purely benign hosts.
- Alerts on other labelled attack scenarios are not counted as false positives.

### Scale, storage and streaming

- Parquet + DuckDB store with paged alert/event queries and a verdict table.
- Rolling-window streaming engine with file follower, replay and stable-identity
  dedupe; batch/stream parity covered by tests.
- Benchmark harness with a 60-second gate; 1M rows in ~10 s on the reference
  machine (see `docs/BENCHMARK.md`).

### Response and integrations

- RPZ (review-gated), blocklist, CEF, JSON-lines, Splunk HEC, Elastic bulk and
  STIX 2.1 exports, with zone-file validation.
- Read-only FastAPI service (`/health`, `/alerts`, `/hosts`, `/incidents`,
  `/stats`, `/verdicts`) with bearer/`X-API-Key` authentication.
- `triage.py` CLI for environments without the dashboard.

### Hardening and delivery

- 90-test pytest suite covering F1-F10, Hypothesis fuzzing, config validation,
  storage, exports, API, streaming and enrichment; 85% core coverage with a CI
  gate.
- GitHub Actions CI on Python 3.11 and 3.12, including the performance gate.
- Pinned requirements, `pyproject.toml`, Dockerfile and docker-compose.
- Documentation set: architecture, parsers, model card, privacy note, runbook,
  integrations, benchmark report and changelog.

### Known limitations

- Streaming is single-process and window-bounded; Kafka is an adapter stub.
- The shipped synthetic data is not a substitute for validation on real
  captures.
- RDAP enrichment is opt-in and cached; unknown domain age never alerts.
- No automatic retention/deletion of stores.
