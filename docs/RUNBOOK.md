# Runbook

## Daily batch flow

```bash
# 1. Ingest a log and build the queryable store
python storage.py --input /var/log/named/query.log --format bind --out data/store

# 2. Start the dashboard
streamlit run dashboard.py          # http://localhost:8501
```

The dashboard opens on the bundled demo data. To analyse a real log, use the
sidebar uploader (size-limited by `app.max_upload_mb`) or point `storage.py` at
the file and query the store through the API.

## Triage flow

```bash
# Highest severity first
python triage.py list --severity Critical

# Full alert with JSON evidence
python triage.py show ALT-0007

# Record a decision
python triage.py verdict ALT-0007 --verdict false_positive --note "known CDN"

# See what verdicts remove, and export the next-run allowlist
python triage.py apply
python triage.py allowlist --out allowlist.txt
```

Add cleared domains to `allowlists.domains` in `config.yaml` (or merge the
exported file in your configuration management). The dashboard applies stored
verdicts automatically on the next run.

## Incident response

1. Open **Incidents** and sort by risk. A host with multiple independent
   detectors is more urgent than a single alert with the same score.
2. Open **Host Investigation** to read the chronological timeline and ATT&CK
   tactics. Confirm the host's role before blocking anything.
3. Open **Domain Detail** to see every query for the registrable domain,
   including NXDOMAIN rate and answer IPs.
4. Corroborate with endpoint/EDR and proxy logs. DNS evidence alone is a lead,
   not a verdict.
5. If confirmed, export RPZ/blocklist after review, then record a
   `true_positive` verdict.
6. If benign, record `false_positive` or `suppress` and add the domain to the
   allowlist.

## Streaming / replay

```bash
# Replay a recorded log as fast as possible
python streaming.py --input sample_logs/bind_sample.log --format bind --window 60

# Tail a live file (single process, bounded by the window)
python -c "from streaming import replay_file; a, s = replay_file('/var/log/zeek/dns.log', fmt='zeek', window_minutes=60); print(s)"
```

`FileFollower` exposes `readline(timeout=...)` and an iterator for custom
consumers; it survives truncation and rotation.

Streaming limits:

- The window is the memory bound. Cost is proportional to traffic inside
  `window_minutes`, not total file size.
- Alerts are emitted once per entity (`detector|src_ip|domain`) until restart.
  A beacon's score grows as more queries arrive; the first emitted alert is
  the earliest crossing of the threshold.
- `KafkaSource` is a placeholder; use the file follower for small deployments.
- Batch and streaming produce the same entity-level alerts on the same data
  (covered by `tests/test_streaming.py`).

## API operations

```bash
export DNSMON_API_TOKEN=...          # never commit this
export DNSMON_STORE=data/store
uvicorn api:app --host 0.0.0.0 --port 8000
curl -s -H "X-API-Key: $DNSMON_API_TOKEN" localhost:8000/health
```

- `/health` is public and reports store counts; use it for liveness.
- If `/alerts` returns 503, the store is missing: run `storage.py`.
- If it returns 401, the token is missing or wrong.
- Rotate the token by restarting the API with a new value; clients must update.

## Performance checks

```bash
python benchmark.py --rows 100000 1000000 --materialise --gate 60
```

The gate fails the command if the largest run exceeds 60 seconds. See
[`BENCHMARK.md`](BENCHMARK.md) for reference numbers and method.

## Troubleshooting

| Symptom | Likely cause | Action |
|---|---|---|
| Zero parsable rows | Wrong `--format` or header | Try `--format csv/bind/zeek`; inspect `df.attrs["parse_warnings"]`. |
| No alerts on real data | Thresholds tuned for synthetic traffic; no domain ages | Check thresholds in `config.yaml`; enable RDAP or supply `domain_age_days`. |
| NRD never fires | `domain_age_days` is unknown and `alert_on_unknown: false` | Enable enrichment or feed ages from an internal source. |
| Beaconing false positives | Legitimate pollers | Add to `allowlists.known_pollers`. |
| Typosquat false positives | Brand-like but legitimate names | Add to `allowlists.domains` or `allowlists.benign_labels`. |
| DGA recall drops after training a model | Model overfits the demo corpus | Retrain on real families; compare with `evaluate.py`. |
| Dashboard upload rejected | File exceeds `app.max_upload_mb` | Split the file or raise the limit deliberately. |
| Slow analysis | Huge single file | Use `storage.py`/Parquet, or stream with a window. |

## Retention and cleanup

- `data/store/` contains sensitive query history. Apply your retention policy.
- `.cache/rdap.sqlite` can be deleted at any time; lookups will be repeated.
- Uploaded dashboard files are never written to disk.
- Remove `models/*.joblib` before packaging if the model is not approved for
  distribution.

## Release checklist

1. `python -m pytest -q --cov` is green (coverage gate 80%).
2. `python benchmark.py --rows 1000000 --materialise --gate 60` passes.
3. `python evaluate.py` metrics are recorded.
4. `SECURITY.md` and `docs/PRIVACY.md` reflect the current behaviour.
5. No tokens, logs, stores or trained models are committed.
6. Tag the release and attach the benchmark/evaluation report.
