# Release report: 2.0.0

## Outcome

The 11-week proposal is implemented against review findings F1-F10. The
pipeline remains offline by default, the public detector functions keep their
signatures, and every change has a regression test or a documented limitation.

| Metric | Before | 2.0.0 |
|---|---|---|
| Tests | none | 90 pytest tests, 85% core coverage |
| CI | none | GitHub Actions, Python 3.11/3.12, coverage gate, perf gate |
| 1M-row end-to-end | not measured; beaconing alone ~7.4 s / 121k rows | 9.9 s on the reference machine |
| DGA recall (synthetic) | 0.85 | 0.85 heuristic / 1.00 with a demo model (upper bound) |
| Benign-host false positives | 0 / 22 | 0 / 22 |
| Dependencies | open `>=` ranges | pinned, `pip-audit` clean |

## Findings closed

| ID | Finding | Fix | Evidence |
|---|---|---|---|
| F1 | BIND failed queries produced two rows | Join `queries` + `query-errors` within a configurable window | `tests/test_parsers.py::test_bind_query_and_error_are_one_row`, `::test_bind_join_recovers_perfect_beacon` |
| F2 | Zeek kept only the first answer | `response_ips` / `answer_ttls` vectors; fast-flux uses all answers | `test_zeek_keeps_all_answer_ips`, `test_fast_flux_sees_all_zeek_ips`, `test_fast_flux_uses_all_answers` |
| F3 | Zeek timestamps used local time | Epoch seconds parsed as UTC | `test_zeek_timestamp_is_utc` |
| F4 | Multi-part TLDs collapsed | `tldextract` PSL + expanded fallback | `test_multi_part_tlds` (9 cases) |
| F5 | Typosquat flagged legitimate names | Label-level v2 + benign-label allowlist | `test_typosquat_benign_lookalikes`, `test_typosquat_match_types` |
| F6 | DGA flagged popular domains | Popular-domain allowlist + config thresholds | `test_dga_does_not_flag_popular_domains` |
| F7 | Domain Detail missed beacon/NXDOMAIN alerts | Match registrable domain derived from every stored query name | `test_domain_detail_matches_subdomain_alerts`, `test_domain_detail_handles_multi_domain_alerts` |
| F8 | Per-group loops and DataFrame hashing | Vectorised beaconing, file/config cache keys, Parquet+DuckDB store | benchmark 1M in 9.9 s; `test_store_summary_and_queries` |
| F9 | Circular, single-instance evaluation | Precision/recall/F1, Wilson intervals, multi-seed, FP-host rate | `test_evaluate_reports_precision_recall_f1`, `test_multi_seed_summary` |
| F10 | Upload temp files leaked, no size limit | In-memory parsing, immediate cleanup, configurable limit | `test_upload_limit_is_enforced`, `test_gzip_input` |

## Weekly deliverables

| Week | Deliverable | Status |
|---|---|---|
| 1 | Green CI, benchmark baseline, finding tests | Done (GitHub issues not created: no writable repo in this environment) |
| 2 | Parser tests (valid/malformed/fuzzed), F1-F4, samples for every format, parser docs | Done (`sample_logs/bind_sample.log`, `zeek_sample.log`, `dns_sample.csv`, `docs/PARSERS.md`) |
| 3 | 1M under 60 s, memory profile, F8/F10, benchmark gate | Done (`--memory`, `--materialise`, CI gate) |
| 4 | Config schema, sample configs, typosquat v2, FP regression suite | Done (`configs/`, tests) |
| 5 | Training script, model card, DGA v2 gain | Done with caveat: demo model gain is an upper bound, no model shipped |
| 6 | Evaluation report, tuning/test protocol, F9 | Done (`docs/EVALUATION.md`); thresholds not retuned, protocol documented |
| 7 | Enrichment tests, privacy note, NRD on real data | Done (offline default, recorded-style RDAP test, `docs/PRIVACY.md`) |
| 8 | Incidents, triage, new risk model, UI refactor, F7 | Done (pages + `triage.py` + tests) |
| 9 | Streaming, rotation, parity tests, replay, live panel | Done (`streaming.py`, parity test, Live Status page); Kafka is a stub |
| 10 | Exports with validation, SIEM guide, API docs, FR-08 | Done (`docs/INTEGRATIONS.md`, `api.py`, tests) |
| 11 | Security review, fuzzing, upload limits, dependency audit, docs, release | Done except git tag (no repository here); coverage 85% |

## Quality evidence

```text
$ python -m pytest -q --cov --cov-report=term-missing
90 passed
TOTAL 85%

$ python benchmark.py --rows 1000000 --materialise --gate 60
1,000,000 rows: parse 6.16 s + detect 3.76 s = 9.92 s
Perf gate passed

$ python -m pip_audit -r requirements.txt
No known vulnerabilities found
```

Evaluation (synthetic seed 42): macro recall 0.981, macro precision 1.00,
macro F1 0.99, 0/22 benign hosts flagged. Multi-seed mean recall 0.982.

## Residual risks and gaps

1. **No real-data validation.** All accuracy numbers are synthetic. The next
   step is a manually labelled sample from a production capture, as described
   in `docs/EVALUATION.md`.
2. **DGA ML is not shipped.** The pipeline works and is tested, but the demo
   model is circular. Train on public family corpora and a Tranco snapshot
   before enabling it.
3. **Streaming is single-process.** The window bounds memory, but there is no
   exactly-once delivery, checkpointing or Kafka consumer. `KafkaSource` is an
   adapter stub with a clear error.
4. **No automatic retention.** Stores and caches grow until an operator deletes
   them; see `docs/PRIVACY.md`.
5. **UI coverage is low.** The dashboard helpers and startup are tested, but
   page rendering is verified by a headless health check rather than unit tests.
6. **Dependency pins are exact.** This is reproducible but requires a deliberate
   upgrade cadence; `pip-audit` and CI are the guardrails.
7. **No git tag or published release.** The working copy is not a git
   repository; tagging is a packaging step for the maintainers.

## Recommended next steps

1. Run a two-week shadow deployment and label a sample of alerts.
2. Add recorded real fixtures for tunnelling, beaconing and fast-flux (the
   current synthetic scenarios have n=1).
3. Train and evaluate the DGA model on real corpora; publish the model card
   with measured numbers.
4. Add date partitioning and retention jobs for the Parquet store.
5. Replace the Kafka stub with a real consumer if throughput requires it.
