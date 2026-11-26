# Parser reference

`log_parser.load_log(path, fmt="auto", config=None, strict=None)` returns a
normalised DataFrame. `load_log_bytes(data, fmt="auto", suffix=".log")` does the
same for an in-memory upload.

## Supported formats

| Format | `fmt` value | Notes |
|---|---|---|
| BIND9 query log | `bind` | Joins `queries:` and `query-errors:` lines into one event. |
| Zeek `dns.log` (TSV) | `zeek` | Reads the `#fields` header; keeps every answer IP and TTL. |
| Zeek JSON lines | `zeek_json` | One JSON object per line. |
| Generic CSV | `csv` | Required columns below; extra columns are kept. |
| gzip | any | `.gz` is decompressed transparently. |
| Auto | `auto` | Detects the format from the first non-empty lines. |

## BIND: query and error join (F1)

A BIND query that fails is logged twice:

```text
18-Aug-2026 10:00:00.123 queries: info: client @0x7f 192.168.1.10#54321 (c2.example.com): query: c2.example.com IN A + (10.0.0.1)
18-Aug-2026 10:00:00.223 query-errors: info: client @0x7f 192.168.1.10#54321 (c2.example.com): view internal: query failed (NXDOMAIN) for c2.example.com/IN/A at query.c:1234
```

The parser joins them on `(client IP, port, query name, qtype)` within
`ingest.bind_merge_window_seconds` (default 5 s). A `query-errors` line with no
matching query becomes its own row rather than being dropped. This fixes the
old behaviour where every failed lookup produced two events, which halved the
apparent beacon interval and inflated its coefficient of variation.

## Zeek: all answers and UTC timestamps (F2/F3)

Zeek writes `answers` and `TTLs` as comma-separated vectors. The parser keeps
the complete list in `response_ips` / `answer_ttls`, with the first answer also
available as `response_ip`. Fast-flux detection uses every answer, not just the
first.

Zeek `ts` is epoch seconds in UTC. It is converted with
`pd.to_datetime(ts, unit="s", utc=True)` and stored as naive UTC, matching the
BIND and CSV paths. Set `ingest.assume_utc=false` only if a custom exporter
writes local timestamps.

## Required CSV columns

```text
timestamp, src_ip, query_name, query_type, response_code, response_ip, ttl
```

`timestamp` must be ISO-8601 or a value pandas can parse. Optional columns
include `response_ips`, `answer_ttls`, `query_size_bytes`, `domain_age_days`
and `ground_truth_label`.

## Validation and strictness

`validate_log()` drops rows with an empty `query_name` or missing timestamp and
records a warning in `df.attrs["parse_warnings"]`. A materially broken file
(more than `ingest.max_bad_row_ratio`, default 25%, and more than 10 bad rows)
raises `LogParseError` with the offending ratio.

- `strict=True` rejects any invalid row.
- `strict=None` uses `ingest.strict` from `config.yaml`.
- Small files tolerate a few bad rows so a single malformed line does not make
  a demo unusable.

## Chunked ingestion

`iter_log_chunks(path, fmt="csv", chunksize=200_000)` yields normalised,
validated chunks for CSV input. It is used by the benchmark and can be used by
custom batch jobs; streaming ingestion lives in `streaming.py`.

## Domain splitting (F4)

`common.split_domain()` uses the Public Suffix List via `tldextract`, with an
offline snapshot and a fallback table for `gov.in`, `nic.in`, `ac.in`,
`edu.in`, `co.in`, `com.sg`, `co.kr`, `com.pk`, `co.uk`, `com.au`, and similar
multi-part suffixes. `mail.gov.in` is therefore `([], "mail.gov.in")`, while
`vpn.example.co.uk` is `(["vpn"], "example.co.uk")`.
