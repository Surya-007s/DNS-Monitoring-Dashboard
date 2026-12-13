"""
threat_intel.py
===============
Optional external threat-intelligence enrichment (VirusTotal API v3) and
GeoIP lookups.

Design constraints (deliberately mirroring ``enrichment.py``):

* **Offline by default.** No network call is made unless
  ``enrichment.virustotal.enabled`` is true *and* the configured API-key
  environment variable is present.  A disabled or unconfigured integration is
  reported as an explicit *unavailable* state.
* **The API key never leaves the backend.** It is read from the environment,
  never written to the cache, never logged and never returned to the UI.
* **Cached.** Every response is stored in a small SQLite database with a TTL,
  so Streamlit reruns do not burn API quota.
* **Rate limited.** VirusTotal's public tier allows very few requests per
  minute; the client throttles to ``rate_limit_per_minute``.
* **Missing intelligence is unknown, never "clean" and never "malicious".**
  This keeps the existing detectors authoritative and avoids new false
  positives.

The module is pure Python (no Streamlit imports) so it can be unit-tested and
reused by the API service.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from common import is_ip, registrable_domain

# ---------------------------------------------------------------------------
# Verdict vocabulary shared with the UI
# ---------------------------------------------------------------------------
VERDICT_MALICIOUS = "malicious"
VERDICT_SUSPICIOUS = "suspicious"
VERDICT_CLEAN = "clean"
VERDICT_UNKNOWN = "unknown"

STATUS_OK = "ok"
STATUS_NOT_FOUND = "not_found"
STATUS_RATE_LIMITED = "rate_limited"
STATUS_ERROR = "error"
STATUS_UNAVAILABLE = "unavailable"

VT_WEB = "https://www.virustotal.com/gui/domain/{domain}"
VT_WEB_IP = "https://www.virustotal.com/gui/ip-address/{ip}"


def _cfg(config):
    if config is not None:
        return config
    from config import get_config
    return get_config()


def virustotal_url(value: str) -> str:
    """Public VirusTotal web page for a domain or IP (no API key involved)."""
    if is_ip(str(value)):
        return VT_WEB_IP.format(ip=value)
    return VT_WEB.format(domain=value)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# SQLite cache with a per-row TTL
# ---------------------------------------------------------------------------

class _Cache:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._connect() as con:
            con.execute(
                "CREATE TABLE IF NOT EXISTS vt_cache ("
                "key TEXT PRIMARY KEY, payload TEXT NOT NULL, "
                "updated_at TEXT NOT NULL)"
            )

    def _connect(self):
        return sqlite3.connect(self.path, timeout=30)

    def get(self, key: str, ttl_hours: float):
        with self._lock, self._connect() as con:
            row = con.execute(
                "SELECT payload, updated_at FROM vt_cache WHERE key = ?", (key,)
            ).fetchone()
        if not row:
            return None
        payload, updated_at = row
        try:
            fetched = datetime.fromisoformat(str(updated_at))
            if fetched.tzinfo is None:
                fetched = fetched.replace(tzinfo=timezone.utc)
            age_h = (datetime.now(timezone.utc) - fetched).total_seconds() / 3600
            if age_h > ttl_hours:
                return None
            return json.loads(payload)
        except (ValueError, json.JSONDecodeError):
            return None

    def put(self, key: str, payload: dict):
        with self._lock, self._connect() as con:
            con.execute(
                "INSERT OR REPLACE INTO vt_cache(key, payload, updated_at) "
                "VALUES (?, ?, ?)",
                (key, json.dumps(payload, default=str), _now_iso()),
            )

    def last_checked(self, key: str):
        with self._lock, self._connect() as con:
            row = con.execute(
                "SELECT updated_at FROM vt_cache WHERE key = ?", (key,)
            ).fetchone()
        return row[0] if row else None


# ---------------------------------------------------------------------------
# Response normalisation (the only place raw VT JSON is interpreted)
# ---------------------------------------------------------------------------

def _stats_from(attrs: dict) -> dict:
    stats = attrs.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)
    timeout = int(stats.get("timeout", 0) or 0)
    total = malicious + suspicious + harmless + undetected + timeout
    return {
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "timeout": timeout,
        "total_engines": total,
        "ratio": f"{malicious + suspicious}/{total}" if total else "0/0",
    }


def _verdict_from(malicious: int, suspicious: int) -> str:
    if malicious > 0:
        return VERDICT_MALICIOUS
    if suspicious > 0:
        return VERDICT_SUSPICIOUS
    return VERDICT_CLEAN


def _categories(attrs: dict) -> list[str]:
    raw = attrs.get("categories") or {}
    if isinstance(raw, dict):
        values = {str(v) for v in raw.values() if v}
    elif isinstance(raw, list):
        values = {str(v) for v in raw if v}
    else:
        values = set()
    return sorted(values)


def _engines(attrs: dict) -> list[dict]:
    """Only real engine entries returned by VT - nothing is fabricated."""
    raw = attrs.get("last_analysis_results") or {}
    if not isinstance(raw, dict):
        return []
    rows = []
    for engine, result in raw.items():
        if not isinstance(result, dict):
            continue
        rows.append({
            "engine": str(engine),
            "category": str(result.get("category", "undetected")),
            "result": result.get("result"),
            "method": result.get("method"),
        })
    # Flagged engines first, then alphabetical for deterministic tables.
    order = {"malicious": 0, "suspicious": 1, "harmless": 2,
             "undetected": 3, "type-unsupported": 4, "timeout": 5}
    rows.sort(key=lambda r: (order.get(r["category"], 9), r["engine"].lower()))
    return rows


def normalise_vt(payload: dict, kind: str = "domain") -> dict:
    """Turn a raw VT v3 object into the flat shape the UI consumes."""
    data = (payload or {}).get("data") or {}
    attrs = data.get("attributes") or {}
    stats = _stats_from(attrs)
    verdict = _verdict_from(stats["malicious"], stats["suspicious"])

    result = {
        "status": STATUS_OK,
        "source": "virustotal",
        "kind": kind,
        "verdict": verdict,
        "categories": _categories(attrs),
        "reputation": attrs.get("reputation"),
        "votes": attrs.get("total_votes") or {},
        "last_analysis_date": attrs.get("last_analysis_date"),
        "last_modification_date": attrs.get("last_modification_date"),
        "engines": _engines(attrs),
        "fetched_at": _now_iso(),
        **stats,
    }
    if kind == "ip":
        result["as_owner"] = attrs.get("as_owner")
        result["asn"] = attrs.get("asn")
        result["country"] = attrs.get("country")
        result["network"] = attrs.get("network")
    else:
        result["registrar"] = attrs.get("registrar")
        result["creation_date"] = attrs.get("creation_date")
        result["popularity_ranks"] = attrs.get("popularity_ranks") or {}
    return result


def _epoch_to_iso(value):
    try:
        if value in (None, ""):
            return None
        return datetime.fromtimestamp(int(value), tz=timezone.utc).isoformat()
    except (ValueError, TypeError, OSError):
        return None


def _humanise_timestamps(result: dict) -> dict:
    for field in ("last_analysis_date", "last_modification_date", "creation_date"):
        if field in result:
            result[field] = _epoch_to_iso(result[field]) or result[field]
    return result


def unavailable(reason: str, kind: str = "domain") -> dict:
    """Explicit, non-committal state for a disabled/unconfigured integration."""
    return {
        "status": STATUS_UNAVAILABLE,
        "source": "virustotal",
        "kind": kind,
        "verdict": VERDICT_UNKNOWN,
        "reason": reason,
        "categories": [],
        "engines": [],
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "timeout": 0,
        "total_engines": 0,
        "ratio": "0/0",
        "fetched_at": None,
    }


# ---------------------------------------------------------------------------
# VirusTotal client
# ---------------------------------------------------------------------------

class VirusTotal:
    def __init__(self, config=None):
        cfg = _cfg(config)
        self.settings = cfg.enrichment.virustotal
        self.cache = _Cache(self.settings.cache_path)
        self._last_request = 0.0
        self._lock = threading.Lock()

    # -- configuration state -------------------------------------------------
    @property
    def api_key(self) -> str | None:
        key = os.environ.get(self.settings.api_key_env, "").strip()
        return key or None

    def available(self) -> bool:
        return bool(self.settings.enabled and self.api_key)

    def status(self) -> dict:
        """Small dict for the integration-status banner (never the key)."""
        if not self.settings.enabled:
            return {
                "state": "disabled",
                "connected": False,
                "detail": "VirusTotal integration is disabled in config.yaml.",
                "key_env": self.settings.api_key_env,
                "last_checked": None,
            }
        if not self.api_key:
            return {
                "state": "no_key",
                "connected": False,
                "detail": f"Set the {self.settings.api_key_env} environment variable to connect.",
                "key_env": self.settings.api_key_env,
                "last_checked": None,
            }
        return {
            "state": "connected",
            "connected": True,
            "detail": "Connected to the VirusTotal API v3.",
            "key_env": self.settings.api_key_env,
            "last_checked": None,
        }

    # -- throttling ----------------------------------------------------------
    def _throttle(self):
        interval = 60.0 / max(self.settings.rate_limit_per_minute, 1)
        with self._lock:
            now = time.monotonic()
            wait = interval - (now - self._last_request)
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.monotonic()

    # -- HTTP ----------------------------------------------------------------
    def _get(self, path: str) -> tuple[int, dict | None, str | None]:
        """Return (status_code, json, error).  0 means a transport failure."""
        import httpx

        url = f"{self.settings.base_url.rstrip('/')}/{path.lstrip('/')}"
        for attempt in range(self.settings.retries + 1):
            try:
                self._throttle()
                response = httpx.get(
                    url,
                    headers={
                        "x-apikey": self.api_key or "",
                        "Accept": "application/json",
                        "User-Agent": "dns-security-monitoring-dashboard/2.0",
                    },
                    timeout=self.settings.timeout_seconds,
                    follow_redirects=True,
                )
                if response.status_code in (200, 404, 429):
                    payload = None
                    try:
                        payload = response.json()
                    except Exception:
                        payload = None
                    return response.status_code, payload, None
                if response.status_code >= 500 and attempt < self.settings.retries:
                    time.sleep(min(2 ** attempt, 8))
                    continue
                return response.status_code, None, f"HTTP {response.status_code}"
            except Exception as exc:  # timeout / dns / json
                if attempt < self.settings.retries:
                    time.sleep(min(2 ** attempt, 8))
                    continue
                return 0, None, str(exc)
        return 0, None, "request failed"

    # -- lookups -------------------------------------------------------------
    def lookup_domain(self, domain: str, force: bool = False) -> dict:
        value = registrable_domain(str(domain)) or str(domain)
        if not value or is_ip(value):
            return unavailable("Not a domain name.", kind="domain")
        return self._lookup(value, key=f"domain:{value}", path=f"domains/{value}",
                            kind="domain", force=force)

    def lookup_ip(self, ip: str, force: bool = False) -> dict:
        value = str(ip).strip()
        if not is_ip(value):
            return unavailable("Not an IP address.", kind="ip")
        return self._lookup(value, key=f"ip:{value}", path=f"ip_addresses/{value}",
                            kind="ip", force=force)

    def _lookup(self, value: str, key: str, path: str, kind: str,
                force: bool) -> dict:
        if not self.available():
            st = self.status()
            return unavailable(st["detail"], kind=kind)

        if not force:
            cached = self.cache.get(key, self.settings.cache_ttl_hours)
            if cached is not None:
                cached["cached"] = True
                cached["last_checked"] = self.cache.last_checked(key)
                return cached

        code, payload, error = self._get(path)
        if code == 404:
            result = unavailable("No VirusTotal record for this indicator.",
                                 kind=kind)
            result.update(status=STATUS_NOT_FOUND, fetched_at=_now_iso())
        elif code == 429:
            result = unavailable("VirusTotal rate limit reached; try again later.",
                                 kind=kind)
            result.update(status=STATUS_RATE_LIMITED, fetched_at=_now_iso())
        elif code == 0 or payload is None:
            result = unavailable(f"VirusTotal request failed: {error}", kind=kind)
            result.update(status=STATUS_ERROR)
        else:
            result = _humanise_timestamps(normalise_vt(payload, kind=kind))
            result["cached"] = False

        self.cache.put(key, result)
        result["last_checked"] = self.cache.last_checked(key)
        return result


# ---------------------------------------------------------------------------
# GeoIP (explicitly configured local database only)
# ---------------------------------------------------------------------------

class GeoIP:
    """Offline GeoIP lookup from a local MaxMind-style ``.mmdb`` database.

    No public web service is contacted.  If no database is configured the
    caller receives an explicit unavailable state - we never invent a country.
    """

    def __init__(self, config=None):
        self.settings = _cfg(config).enrichment.geoip
        self._reader = None
        self._loaded = False

    def available(self) -> bool:
        if not self.settings.enabled:
            return False
        path = Path(self.settings.database_path or "")
        return bool(self.settings.database_path) and path.exists()

    def _load(self):
        if self._loaded:
            return self._reader
        self._loaded = True
        if not self.available():
            return None
        try:
            import maxminddb  # optional dependency
        except ImportError:
            return None
        try:
            self._reader = maxminddb.open_database(self.settings.database_path)
        except Exception:
            self._reader = None
        return self._reader

    def lookup(self, ip: str) -> dict:
        value = str(ip).strip()
        if not is_ip(value):
            return {"status": STATUS_UNAVAILABLE, "source": "geoip",
                    "reason": "Not an IP address."}
        if not self.settings.enabled:
            return {"status": STATUS_UNAVAILABLE, "source": "geoip",
                    "reason": "GeoIP is disabled in config.yaml."}
        reader = self._load()
        if reader is None:
            return {"status": STATUS_UNAVAILABLE, "source": "geoip",
                    "reason": "No local GeoIP database (install maxminddb and "
                              "set enrichment.geoip.database_path)."}
        try:
            record = reader.get(value) or {}
        except Exception as exc:
            return {"status": STATUS_ERROR, "source": "geoip", "reason": str(exc)}
        country = (record.get("country") or {}).get("iso_code") \
            or (record.get("registered_country") or {}).get("iso_code")
        city = (record.get("city") or {}).get("names", {}).get("en")
        asn = record.get("autonomous_system_number")
        org = record.get("autonomous_system_organization")
        return {
            "status": STATUS_OK,
            "source": "geoip",
            "country": country,
            "city": city,
            "asn": asn,
            "org": org,
            "fetched_at": _now_iso(),
        }
