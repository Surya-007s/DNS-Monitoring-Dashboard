# Threat Intelligence (optional)

This document covers the optional external enrichment used by the **Domain
Detail** page. It is deliberately conservative: the dashboard stays
offline-first and the eight local DNS detectors remain the source of truth.

## What it adds

| Capability | Source | Where it appears |
|---|---|---|
| Domain reputation / detection ratio | VirusTotal API v3 | Domain Detail → Overview |
| Engine-by-engine verdicts | VirusTotal API v3 | Domain Detail → Overview / Threat Intelligence |
| Categories (phishing, malware, …) | VirusTotal API v3 | Overview panel, enrichment cards |
| IP reputation for answer IPs | VirusTotal API v3 | Threat Intelligence tab |
| Registration facts (registrar, dates, age) | RDAP (`rdap.org`) | Overview → Domain information |
| Country / ASN / organisation | Local MaxMind `.mmdb` | Enrichment cards, Threat Intelligence |
| Related domains | Local DNS observations | Enrichment cards, Threat Intelligence |
| Indicator match | Local intel files | Enrichment cards, Threat Intelligence |

Nothing here creates or suppresses a detector alert. Detector findings remain
authoritative; intelligence only adds context.

## Enabling VirusTotal

1. Obtain a VirusTotal API key.
2. Export it as an environment variable (never commit it):

   ```bash
   # Linux / macOS
   export VT_API_KEY="your-key"
   # Windows PowerShell
   $env:VT_API_KEY = "your-key"
   ```

3. Enable the integration in `config.yaml`:

   ```yaml
   enrichment:
     virustotal:
       enabled: true
       api_key_env: "VT_API_KEY"      # name of the env var, not the key
       base_url: "https://www.virustotal.com/api/v3"
       cache_path: ".cache/virustotal.sqlite"
       cache_ttl_hours: 24
       rate_limit_per_minute: 4
       timeout_seconds: 15
       retries: 1
   ```

4. Restart Streamlit (module-level config is cached in the process).

If `enabled` is false or the variable is missing, the UI shows
*"VirusTotal integration not connected."* and makes **no network call**.

## Quotas and caching

The public VirusTotal tier is very small (typically 4 requests/minute and a
daily cap). The client therefore:

* throttles to `rate_limit_per_minute`;
* caches every response in SQLite for `cache_ttl_hours`;
* exposes a **Recheck VirusTotal** button that forces a fresh lookup;
* reports rate limiting and timeouts as explicit states rather than errors.

Because of the quota, the Dashboard queries intelligence **per domain you are
looking at**, not every row in the log.

## Privacy

* Domain and IP indicators are sent to VirusTotal **only** when the integration
  is enabled and you open the Domain Detail page.
* RDAP sends only the registrable domain to `rdap.org`.
* GeoIP is offline (local database); no web service is contacted.
* The API key is read from the environment, used in the request header, and
  never written to logs, the cache, or the UI.

If your organisation treats internal domain names as sensitive, leave the
integration disabled or restrict it to a private VirusTotal tier.

## Field reference

`threat_intel.VirusTotal.lookup_domain()` / `lookup_ip()` return a flat dict:

| Field | Meaning |
|---|---|
| `status` | `ok`, `not_found`, `rate_limited`, `error`, `unavailable` |
| `verdict` | `malicious`, `suspicious`, `clean`, `unknown` |
| `ratio` | flagged engines / total engines, e.g. `7/77` |
| `malicious`, `suspicious`, `harmless`, `undetected`, `timeout` | raw counts |
| `categories` | de-duplicated category labels |
| `reputation` | community score |
| `votes` | `{harmless, malicious}` community votes |
| `last_analysis_date` | ISO timestamp |
| `engines` | list of `{engine, category, result, method}` (real rows only) |
| `fetched_at`, `last_checked`, `cached` | cache metadata |

`domain_intel.build_assessment()` uses these values **only to escalate** the
banner when VirusTotal actually reports something; an unavailable integration
never changes the verdict.
