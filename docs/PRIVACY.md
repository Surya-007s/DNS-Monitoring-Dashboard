# Privacy note

## Default posture: offline

The project is offline by default. With the shipped `config.yaml`
(`enrichment.offline: true`), the application makes **no outbound network
requests**:

- No DNS lookups are performed to resolve or validate names.
- No WHOIS/RDAP queries are made.
- No telemetry, crash reporting or update checks are sent.
- No log content leaves the machine.

`tldextract` uses a bundled Public Suffix List snapshot; it does not fetch the
list at runtime.

## What leaves the network when RDAP is enabled

If an operator sets `enrichment.offline: false` (or runs
`python enrichment.py --online`), the only data sent is the **registrable
domain** (for example `example.com`) in an HTTPS GET to the configured
`enrichment.rdap_base_url` (default `https://rdap.org/domain/{domain}`).

It never sends:

- source IP addresses, hostnames or usernames,
- full query names or subdomains,
- response codes, TTLs or query volume,
- analyst notes or verdicts.

Lookups are rate-limited (`enrichment.rate_limit_per_second`, default 1/s),
retried at most `enrichment.retries` times, and cached in a local SQLite file
(`enrichment.cache_path`, default `.cache/rdap.sqlite`). The cache contains the
registrable domain, registration date, registrar and a timestamp.

If your jurisdiction treats domain lookups as personal data, keep enrichment
offline and feed `domain_age_days` from an internal registration feed instead.

## Local threat-intel files

`enrichment.intel_files` accepts local plain-text or CSV exports (for example
abuse.ch). Files are read locally and matched against the registrable domain.
Nothing is uploaded. Intel matches are corroborating evidence and never the
sole reason for an alert.

## Stored data

- `data/store/` contains Parquet copies of events and alerts, plus a DuckDB
  database with analyst verdicts. Treat it as sensitive: it can contain internal
  host IPs and browsing history.
- Uploaded files in the dashboard are parsed in memory and are not written to
  disk.
- The API is read-only and does not log request bodies.

## Retention

There is no automatic deletion. Operators should:

1. Set a retention period appropriate to their policy.
2. Delete old `events.parquet` / `alerts.parquet` partitions and rebuild the
   store, or export only the required window.
3. Remove `.cache/rdap.sqlite` when it is no longer needed.

## Logging

The CLI and API print operational messages to stdout/stderr. They do not log
full query names by default; the dashboard displays them because that is its
purpose. Avoid running with debug logging in production.

## Contact

Report privacy or security issues privately as described in
[`SECURITY.md`](../SECURITY.md).
