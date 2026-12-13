"""
enrichment.py
=============
Opt-in domain enrichment (FR-06, week 7).

Two independent sources:

1. RDAP registration age / registrar, used by the newly-registered-domain
   detector on real traffic.  Offline by default; when enabled it uses a
   persistent SQLite cache, a per-process rate limit, retries and a hard
   timeout.  A failed lookup returns ``None`` (unknown), and the NRD detector
   never alerts on unknown age.
2. Local threat-intel files (for example an abuse.ch export).  Matches are
   corroborating evidence attached to alerts, never the sole reason for one.

Privacy: when ``offline=True`` (the default) this module makes no network
calls.  When enabled, only the registrable domain string is sent to the
configured RDAP base URL.  See docs/PRIVACY.md.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from common import is_ip, registrable_domain


def _cfg(config):
    if config is not None:
        return config
    from config import get_config
    return get_config()


# ---------------------------------------------------------------------------
# Small SQLite cache (works without extra dependencies)
# ---------------------------------------------------------------------------

class _Cache:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._connect() as con:
            con.execute(
                "CREATE TABLE IF NOT EXISTS rdap_cache ("
                "domain TEXT PRIMARY KEY, payload TEXT NOT NULL, "
                "updated_at TEXT NOT NULL)"
            )

    def _connect(self):
        return sqlite3.connect(self.path, timeout=30)

    def get(self, domain: str):
        with self._lock, self._connect() as con:
            row = con.execute(
                "SELECT payload FROM rdap_cache WHERE domain = ?", (domain,)
            ).fetchone()
        if not row:
            return None
        try:
            return json.loads(row[0])
        except json.JSONDecodeError:
            return None

    def put(self, domain: str, payload: dict):
        with self._lock, self._connect() as con:
            con.execute(
                "INSERT OR REPLACE INTO rdap_cache(domain, payload, updated_at) "
                "VALUES (?, ?, ?)",
                (domain, json.dumps(payload, default=str),
                 datetime.now(timezone.utc).isoformat()),
            )


# ---------------------------------------------------------------------------
# RDAP client
# ---------------------------------------------------------------------------

def _parse_rdap(payload: dict) -> dict:
    registered = None
    expiration = None
    last_changed = None
    for event in payload.get("events", []) or []:
        action = str(event.get("eventAction", "")).lower()
        if action == "registration" and registered is None:
            registered = event.get("eventDate")
        elif action in ("expiration", "expiry") and expiration is None:
            expiration = event.get("eventDate")
        elif action == "last changed" and last_changed is None:
            last_changed = event.get("eventDate")

    age_days = None
    if registered:
        try:
            dt = datetime.fromisoformat(str(registered).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            age_days = max(0.0, (datetime.now(timezone.utc) - dt).total_seconds() / 86400)
        except ValueError:
            age_days = None

    registrar = None
    for entity in payload.get("entities", []) or []:
        roles = {str(r).lower() for r in entity.get("roles", []) or []}
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1:
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                    registrar = item[3]
                    break
        if registrar:
            break

    return {
        "registered": registered,
        "expiration": expiration,
        "last_changed": last_changed,
        "age_days": round(age_days, 2) if age_days is not None else None,
        "registrar": registrar,
        "source": "rdap",
    }


class RDAPEnricher:
    def __init__(self, config=None):
        cfg = _cfg(config)
        self.settings = cfg.enrichment
        self.cache = _Cache(self.settings.cache_path)
        self._last_request = 0.0
        self._lock = threading.Lock()

    def _throttle(self):
        interval = 1.0 / max(self.settings.rate_limit_per_second, 0.001)
        with self._lock:
            now = time.monotonic()
            wait = interval - (now - self._last_request)
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.monotonic()

    def _request(self, domain: str) -> dict | None:
        import httpx

        url = self.settings.rdap_base_url.format(domain=domain)
        last_error = None
        for attempt in range(self.settings.retries + 1):
            try:
                self._throttle()
                response = httpx.get(
                    url, timeout=self.settings.timeout_seconds,
                    follow_redirects=True,
                    headers={
                        "Accept": "application/rdap+json",
                        "User-Agent": "dns-security-monitoring-dashboard/2.0",
                    },
                )
                if response.status_code == 404:
                    return {"age_days": None, "registrar": None,
                            "source": "rdap", "status": "not_found"}
                response.raise_for_status()
                return _parse_rdap(response.json())
            except Exception as exc:  # network/HTTP/JSON
                last_error = exc
                if attempt < self.settings.retries:
                    time.sleep(min(2 ** attempt, 8))
        return {"age_days": None, "registrar": None,
                "source": "rdap", "status": "error", "error": str(last_error)}

    def lookup(self, domain: str, offline: bool | None = None) -> dict | None:
        domain = registrable_domain(domain)
        if not domain or is_ip(domain):
            return None
        cached = self.cache.get(domain)
        if cached is not None:
            return cached
        if self.settings.offline if offline is None else offline:
            return None
        result = self._request(domain)
        if result is not None:
            self.cache.put(domain, result)
        return result


# ---------------------------------------------------------------------------
# Local threat-intel files
# ---------------------------------------------------------------------------

def load_intel_files(paths: list[str] | None) -> set[str]:
    """Load domains/IPs from plain-text or CSV intel exports.

    Lines beginning with ``#`` are ignored; the first whitespace/comma field
    is used, so URLhaus/Feodo-style CSV exports work without a schema.
    """
    indicators = set()
    for path in paths or []:
        file_path = Path(path)
        if not file_path.exists():
            continue
        for line in file_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            value = line.replace(",", " ").split()[0].strip().lower().rstrip(".")
            if value.startswith(("http://", "https://")):
                value = value.split("://", 1)[1].split("/", 1)[0]
            if value and value not in {"domain", "url", "indicator"}:
                indicators.add(value)
    return indicators


def enrich_dataframe(df: pd.DataFrame, config=None, offline: bool | None = None,
                     max_domains: int | None = None) -> pd.DataFrame:
    """Attach ``domain_age_days``, ``registrar`` and ``intel_match`` columns.

    Existing ``domain_age_days`` values (for example the synthetic generator's
    simulated ages) are preserved when a lookup returns unknown.
    """
    if df is None or df.empty:
        return df
    cfg = _cfg(config)
    out = df.copy()

    intel = load_intel_files(cfg.enrichment.intel_files)
    if intel:
        def _intel_match(value):
            if pd.isna(value):
                return False
            text = str(value).strip().lower().rstrip(".")
            if not text:
                return False
            return text in intel or registrable_domain(text) in intel

        out["intel_match"] = (
            out["query_name"].map(_intel_match)
            | out["registrable_domain"].map(_intel_match)
            | out.get("response_ip", pd.Series(index=out.index, dtype=object)).map(_intel_match)
        )
    else:
        out["intel_match"] = False

    enricher = RDAPEnricher(cfg)
    domains = [
        d for d in out["registrable_domain"].dropna().unique()
        if d and not is_ip(d)
    ]
    if max_domains is not None:
        domains = domains[:max_domains]

    ages, registrars, statuses = {}, {}, {}
    for domain in domains:
        result = enricher.lookup(domain, offline=offline)
        if result is None:
            continue
        statuses[domain] = result.get("status", "ok")
        if result.get("age_days") is not None:
            ages[domain] = result["age_days"]
        if result.get("registrar"):
            registrars[domain] = result["registrar"]

    if "domain_age_days" not in out.columns:
        out["domain_age_days"] = pd.NA
    if ages:
        looked_up = out["registrable_domain"].map(ages)
        out["domain_age_days"] = looked_up.combine_first(out["domain_age_days"])
    out["registrar"] = out["registrable_domain"].map(registrars)
    out["enrichment_status"] = out["registrable_domain"].map(
        lambda domain: statuses.get(domain, "unknown")
    )
    return out


def main():
    import argparse
    from log_parser import load_log

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default="data/dns_log_synthetic.csv")
    parser.add_argument("--out", default="data/enriched.parquet")
    parser.add_argument("--online", action="store_true",
                        help="allow RDAP network lookups (default: offline)")
    parser.add_argument("--max-domains", type=int, default=100)
    args = parser.parse_args()

    events = load_log(args.input)
    enriched = enrich_dataframe(events, offline=not args.online,
                                max_domains=args.max_domains)
    enriched.to_parquet(args.out, index=False)
    known = int(enriched["domain_age_days"].notna().sum()) if "domain_age_days" in enriched else 0
    print(f"Wrote {len(enriched)} rows to {args.out}; known domain ages: {known}")


if __name__ == "__main__":
    main()
