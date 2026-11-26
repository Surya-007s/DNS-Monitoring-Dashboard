# Benchmark report (NFR-02)

## Target

1,000,000 DNS queries analysed end to end in **under 60 seconds**, with a CI
gate that fails a regression.

## Reference run

| Item | Value |
|---|---|
| Date | 2026-11-25 |
| OS | Windows 11 Pro |
| CPU | Intel Core Ultra 9 288V |
| RAM | 32 GB |
| Python | 3.12.10 |
| pandas / DuckDB / Arrow | 3.1.1 / 2.0.1 / 26.0.1 |

Command:

```bash
python benchmark.py --rows 100000 1000000 --materialise --gate 60 \
  --out docs/benchmark_results.json
```

| Rows | Parse (s) | Detect (s) | Total (s) | Detect rows/s | Alerts |
|---:|---:|---:|---:|---:|---:|
| 100,000 | 0.493 | 1.465 | 1.958 | 68,254 | 416 |
| 1,000,000 | 6.159 | 3.762 | 9.921 | 265,792 | 416 |

The 1M run finishes in about **10 seconds**, roughly six times inside the
60-second budget. CI runs the 100k gate on every push.

## Memory profile

```bash
python benchmark.py --rows 1000000 --materialise --memory
```

| Rows | Peak Python allocation | Wall time with tracemalloc |
|---:|---:|---:|
| 1,000,000 | 542 MB | 110 s |

`tracemalloc` instruments every allocation and is far too slow for a timing
gate; run it separately when investigating memory. The 542 MB peak covers the
parsed frame, the tiled frame and detector intermediates. For comparison, the
same run without instrumentation is 9.9 s. Reducing this further would mean
narrower dtypes, dropping intermediate columns before detection, or processing
in chunks/streaming.

## Method

`benchmark.py`:

1. Parses the input file once (`parse_seconds`).
2. Tiles the normalised frame with shifted timestamps until it reaches the
   requested row count.
3. With `--materialise`, writes that frame to a temporary CSV and re-parses it,
   so `parse_seconds` includes real CSV I/O and normalisation.
4. Runs `run_all_detectors()` and reports wall-clock time.

The temporary CSV is deleted automatically.

## Why alert counts do not scale with rows

Most detectors aggregate by entity: one DGA alert per domain, one fast-flux
alert per domain, one beaconing alert per (host, domain). Tiling repeats the
same entities, so the alert count stays flat while row count grows. This is the
intended behaviour (an alert is not a per-query log line), but it means the
benchmark measures detector cost, not alert volume.

## Caveats

- The input is the bundled synthetic dataset tiled to size. It is representative
  of column cardinality but not of a real capture's domain distribution or
  malformed-line rate.
- This is a single-node, warm-cache run. Cold disk, container CPU limits and
  network filesystems will be slower.
- DuckDB/Parquet query time is not included; this measures ingest + detection.
- Re-run on your own reference runner before signing off a deployment. The CI
  gate exists to catch regressions, not to certify hardware.

## Reproducing

```bash
python benchmark.py --rows 100000 --gate 60
python benchmark.py --rows 1000000 --materialise --gate 60
```

The command exits non-zero if the largest run exceeds the gate.
