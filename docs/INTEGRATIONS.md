# Response and SIEM integrations

All exports are pure functions of the alert table and configuration. They do
not change detection state. Use `--min-score` to raise the bar at export time;
the default comes from `export.min_score` (65).

## Safety gate

`export.require_review: true` means the RPZ exporter raises `ReviewRequired`
unless the caller passes `approved=True` (CLI `--approve`, dashboard checkbox).
Every export also removes domains on `allowlists.domains` and single-label
names. The RPZ exporter writes the exact observed name (for example
`beacon.c2.example.com`) rather than the whole registrable domain, so a single
bad subdomain does not take out a legitimate parent.

## RPZ

```bash
python export.py --input data/store/alerts.parquet --format rpz \
  --min-score 80 --approve --out out/dnsmon.rpz
```

The file starts with `$TTL`, an SOA and NS record, then one `CNAME .` per name
plus a wildcard:

```text
bad.example.com. CNAME .
*.bad.example.com. CNAME .
```

Validate before loading:

```bash
named-checkzone rpz out/dnsmon.rpz
```

Reload BIND with `rndc reload` (or your normal configuration management).
Keep the previous zone file so rollback is a copy-and-reload.

## Domain blocklist

```bash
python export.py --input data/store/alerts.parquet --format blocklist --out out/blocklist.txt
```

One domain per line, suitable for a firewall, proxy or DNS sinkhole that does
not consume RPZ.

## CEF / syslog (ArcSight, Splunk, Wazuh)

```bash
python export.py --input data/store/alerts.parquet --format cef --out out/dnsmon.cef
```

One CEF line per (alert, host):

```text
CEF:0|CyArt Tech|DNS Security Monitoring Dashboard|2.0|dga|...|90|src=10.0.0.5 dhost=... cs1Label=MITRE Technique cs1=T1568.002 ...
```

Forward with your syslog agent (for example `rsyslog` omfwd or Wazuh
`localfile`). Pipes, equals signs and newlines are escaped.

## Splunk HTTP Event Collector

```bash
python export.py --input data/store/alerts.parquet --format splunk --out out/hec.json
curl -k https://splunk:8088/services/collector/event \
  -H "Authorization: Splunk $SPLUNK_HEC_TOKEN" \
  -H "Content-Type: application/json" --data @out/hec.json
```

Each event uses `sourcetype=dnsmon:alert`. Create the token with the
`/services/collector` endpoint enabled.

## Elasticsearch / OpenSearch bulk

```bash
python export.py --input data/store/alerts.parquet --format elastic --out out/bulk.ndjson
curl -k -H "Content-Type: application/x-ndjson" \
  -u elastic:$ELASTIC_PASSWORD \
  --data-binary @out/bulk.ndjson \
  "https://elastic:9200/_bulk?refresh=true"
```

The document `_id` is the alert fingerprint, so re-sending is idempotent. Create
an index template that maps `severity_score` as a float and `timestamp` as a
date.

## STIX 2.1

```bash
python export.py --input data/store/alerts.parquet --format stix --out out/stix.json
```

Produces a minimal bundle of `indicator` objects with
`[domain-name:value = '...']` patterns. Import into a TIP that accepts STIX 2.1.

## JSON lines

```bash
python export.py --input data/store/alerts.parquet --format json --out out/alerts.jsonl
```

Stable field names for custom pipelines. One JSON object per line.

## Read API

```bash
export DNSMON_API_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export DNSMON_STORE=data/store
uvicorn api:app --host 0.0.0.0 --port 8000
```

```bash
curl -H "Authorization: Bearer $DNSMON_API_TOKEN" \
  "http://localhost:8000/alerts?severity=Critical&limit=20"
curl -H "X-API-Key: $DNSMON_API_TOKEN" http://localhost:8000/incidents
```

Endpoints: `/health` (public), `/alerts`, `/alerts/{id}`, `/hosts`,
`/incidents`, `/stats`, `/verdicts`. Pagination uses `limit`/`offset`; filters
include `severity`, `detector`, `host`, `domain`, `since`, `until`.

`api.allow_anonymous` (or `DNSMON_API_ALLOW_ANONYMOUS=1`) exists for local
demos only. With no token configured and anonymous disabled, authenticated
endpoints return 503 rather than silently allowing access.

## Recommended workflow

1. Export to a staging file and review the domains.
2. Tick the review gate / pass `--approve` only after review.
3. Load into a canary resolver or a small group first.
4. Watch query failures and help-desk tickets for 24 hours.
5. Roll back by restoring the previous zone/blocklist if legitimate traffic
   breaks.
