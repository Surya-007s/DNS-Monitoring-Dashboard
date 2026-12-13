"""
config.py
=========
Versioned, validated configuration for the DNS Security Monitoring Dashboard.

Everything that used to be a hard-coded constant (detector thresholds, brand
watchlists, allowlists, DoH providers, risk weights) now lives in
``config.yaml`` and is validated by Pydantic at start-up.  Invalid config
fails fast with a readable error instead of silently changing detector
behaviour.

Usage:
    from config import load_config
    cfg = load_config()                 # config.yaml next to this module
    cfg = load_config("my_config.yaml")
    cfg = load_config()                 # DNSMON_CONFIG env var also works

The model is deliberately strict (``extra="forbid"``): a typo in a YAML key is
an error, not a silently ignored setting.
"""

from __future__ import annotations

import hashlib
import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config.yaml"

# Small, offline defaults so the app still works when config.yaml is absent.
DEFAULT_BRANDS = [
    "google.com", "paypal.com", "microsoft.com", "apple.com", "amazon.com",
    "facebook.com", "github.com", "netflix.com", "chase.com", "dropbox.com",
    "instagram.com", "whatsapp.com", "linkedin.com", "twitter.com",
    "hdfcbank.com", "icicibank.com", "sbi.co.in", "axisbank.com",
    "kotak.com", "flipkart.com", "swiggy.com", "zomato.com", "paytm.com",
    "phonepe.com", "binance.com", "coinbase.com", "metamask.io",
    "docusign.com", "salesforce.com", "zoom.us", "slack.com", "spotify.com",
    "steamcommunity.com", "telegram.org",
]
DEFAULT_DOMAINS = [
    "google.com", "youtube.com", "microsoft.com", "office.com", "office365.com",
    "live.com", "outlook.com", "github.com", "github.io", "gitlab.com",
    "stackoverflow.com", "wikipedia.org", "amazon.com", "apple.com",
    "icloud.com", "cloudflare.com", "akadns.net", "akamai.net",
    "linkedin.com", "slack.com", "zoom.us", "dropbox.com", "netflix.com",
    "spotify.com", "adobe.com", "salesforce.com", "notion.so",
    "atlassian.com", "gmail.com", "reddit.com", "twitter.com", "x.com",
    "npmjs.com", "python.org", "docker.com", "ubuntu.com", "mozilla.org",
    "wordpress.com", "bing.com", "yahoo.com", "hdfcbank.com", "icicibank.com",
    "sbi.co.in", "axisbank.com", "kotak.com", "qualcomm.com", "swiggy.com",
    "zomato.com", "tiktokcdn.com", "tiktok.com", "whatsapp.com",
    "instagram.com", "facebook.com", "telegram.org", "discord.com",
    "twitch.tv", "steamcommunity.com", "ebay.com", "walmart.com",
    "flipkart.com", "paytm.com", "phonepe.com", "binance.com", "coinbase.com",
    "metamask.io", "docusign.com", "okta.com", "auth0.com", "onelogin.com",
    "duosecurity.com", "crowdstrike.com", "sentinelone.com", "splunk.com",
    "elastic.co", "wazuh.com", "virustotal.com", "abuse.ch",
    "case.com", "phase.com", "apply.com", "ample.com", "apple.co",
    "google.co.in", "google.co.uk", "amazon.co.uk", "amazon.in",
]
DEFAULT_DOH = [
    "cloudflare-dns.com", "dns.google", "doh.opendns.com",
    "mozilla.cloudflare-dns.com", "dns.quad9.net", "doh.cleanbrowsing.org",
    "dns.nextdns.io", "doh.libredns.gr",
]
DEFAULT_BENIGN_LABELS = [
    "case", "phase", "apply", "ample", "chase", "cache", "grape", "apple",
    "micro", "soft", "face", "book", "drop", "box", "net", "flix", "pay",
    "pal", "git", "hub", "lab", "map", "open", "phone", "pe", "steam",
    "community",
]
DEFAULT_POLLERS = [
    "time.windows.com", "time.apple.com", "time.cloudflare.com",
    "pool.ntp.org", "updates.microsoft.com", "update.googleapis.com",
    "connectivity-check.ubuntu.com",
]
DEFAULT_RELIABILITY = {
    "dga": 0.90, "tunneling": 0.95, "beaconing": 0.85,
    "nxdomain_spike": 0.80, "typosquat": 0.75, "fast_flux": 0.90,
    "newly_registered": 0.70, "doh_evasion": 0.50,
}


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class AppSettings(_Model):
    name: str = "DNS Security Monitoring Dashboard"
    max_upload_mb: int = Field(default=50, ge=1, le=2048)
    page_size: int = Field(default=500, ge=25, le=10000)


class IngestSettings(_Model):
    # F1: a BIND "query-errors" line is joined to the matching "queries" line
    # when both are present within this many seconds.
    bind_merge_window_seconds: float = Field(default=5.0, gt=0, le=120)
    chunk_size: int = Field(default=200_000, ge=1000)
    strict: bool = False
    # Zeek timestamps are epoch seconds; they are always normalised to UTC.
    assume_utc: bool = True
    max_bad_row_ratio: float = Field(default=0.25, ge=0, le=1)


class DgaSettings(_Model):
    enabled: bool = True
    min_label_len: int = Field(default=6, ge=3, le=63)
    score_threshold: float = Field(default=45.0, ge=0, le=100)
    use_ml: bool = True
    ml_model_path: str = "models/dga_ngram.joblib"
    ml_weight: float = Field(default=0.65, ge=0, le=1)
    ml_min_probability: float = Field(default=0.50, ge=0, le=1)


class TunnelingSettings(_Model):
    enabled: bool = True
    min_queries: int = Field(default=20, ge=2)
    score_threshold: float = Field(default=45.0, ge=0, le=100)
    min_unique_ratio: float = Field(default=0.0, ge=0, le=1)
    # Cross-host aggregation: many hosts talking to one domain is itself a
    # signal for a shared tunnel / C2 endpoint.
    cross_host_weight: float = Field(default=0.10, ge=0, le=1)


class BeaconingSettings(_Model):
    enabled: bool = True
    min_queries: int = Field(default=6, ge=3)
    cv_threshold: float = Field(default=0.20, gt=0, le=2)
    score_threshold: float = Field(default=50.0, ge=0, le=100)
    max_interval_sec: float = Field(default=86_400, gt=0)


class NxdomainSettings(_Model):
    enabled: bool = True
    window_minutes: float = Field(default=5.0, gt=0, le=1440)
    count_threshold: int = Field(default=20, ge=2)
    min_total: int = Field(default=10, ge=2)


class TyposquatSettings(_Model):
    enabled: bool = True
    max_distance: int = Field(default=2, ge=1, le=3)
    min_brand_len: int = Field(default=5, ge=3)
    score_threshold: float = Field(default=45.0, ge=0, le=100)
    edit_score: float = Field(default=88.0, ge=0, le=100)
    distance_penalty: float = Field(default=24.0, ge=0, le=100)
    homoglyph_score: float = Field(default=92.0, ge=0, le=100)
    combosquat_score: float = Field(default=72.0, ge=0, le=100)
    tld_swap_score: float = Field(default=52.0, ge=0, le=100)


class FastFluxSettings(_Model):
    enabled: bool = True
    min_resolved: int = Field(default=8, ge=2)
    min_distinct_ips: int = Field(default=4, ge=2)
    score_threshold: float = Field(default=45.0, ge=0, le=100)
    short_ttl_sec: float = Field(default=300.0, gt=0)


class NewlyRegisteredSettings(_Model):
    enabled: bool = True
    max_age_days: float = Field(default=7.0, gt=0, le=3650)
    score_threshold: float = Field(default=40.0, ge=0, le=100)
    # Unknown age (offline mode, RDAP failure) must never alert.
    alert_on_unknown: bool = False


class DohSettings(_Model):
    enabled: bool = True
    score: float = Field(default=55.0, ge=0, le=100)


class DetectorsSettings(_Model):
    dga: DgaSettings = DgaSettings()
    tunneling: TunnelingSettings = TunnelingSettings()
    beaconing: BeaconingSettings = BeaconingSettings()
    nxdomain_spike: NxdomainSettings = NxdomainSettings()
    typosquat: TyposquatSettings = TyposquatSettings()
    fast_flux: FastFluxSettings = FastFluxSettings()
    newly_registered: NewlyRegisteredSettings = NewlyRegisteredSettings()
    doh_evasion: DohSettings = DohSettings()
    # Alert de-duplication: same host + domain + detector inside this window
    # is one alert, not N.
    dedupe_window_minutes: float = Field(default=30.0, ge=0)


class AllowlistSettings(_Model):
    # Popular / organisation-specific domains that must never be flagged by
    # DGA, typosquat or NRD.  Bundled snapshot is intentionally small and
    # offline; replace with a Tranco top-N file for production.
    domains: list[str] = Field(default_factory=lambda: list(DEFAULT_DOMAINS))
    brands: list[str] = Field(default_factory=lambda: list(DEFAULT_BRANDS))
    doh_providers: list[str] = Field(default_factory=lambda: list(DEFAULT_DOH))
    # Common English labels that are one edit away from a brand but are not
    # impersonation (fixes the "case.com / phase.com" class of F5 noise).
    benign_labels: list[str] = Field(default_factory=lambda: list(DEFAULT_BENIGN_LABELS))
    # Legitimate fixed-interval services (NTP, mail sync, update checkers).
    known_pollers: list[str] = Field(default_factory=lambda: list(DEFAULT_POLLERS))

    @field_validator("domains", "brands", "doh_providers", "known_pollers", mode="after")
    @classmethod
    def _normalise_domains(cls, values: list[str]) -> list[str]:
        out = []
        for value in values:
            value = str(value).strip().lower().rstrip(".")
            if value and value not in out:
                out.append(value)
        return out

    @field_validator("benign_labels", mode="after")
    @classmethod
    def _normalise_labels(cls, values: list[str]) -> list[str]:
        return sorted({str(v).strip().lower() for v in values if str(v).strip()})


class RiskSettings(_Model):
    # Reliability is a 0-1 multiplier measured on held-out / public data in
    # week 6.  These are conservative starting values, not claims of accuracy.
    detector_reliability: dict[str, float] = Field(
        default_factory=lambda: dict(DEFAULT_RELIABILITY)
    )
    corroboration_weight: float = Field(default=8.0, ge=0, le=100)
    tactic_bonus: float = Field(default=4.0, ge=0, le=100)
    chain_bonus: float = Field(default=8.0, ge=0, le=100)
    max_corroboration: float = Field(default=30.0, ge=0, le=100)
    incident_gap_minutes: float = Field(default=30.0, gt=0)

    @field_validator("detector_reliability", mode="after")
    @classmethod
    def _bounded(cls, values: dict[str, float]) -> dict[str, float]:
        return {k: float(min(1.0, max(0.0, v))) for k, v in values.items()}


class VirusTotalSettings(_Model):
    """VirusTotal API v3 - disabled unless explicitly enabled + key present."""
    enabled: bool = False
    api_key_env: str = "VT_API_KEY"
    base_url: str = "https://www.virustotal.com/api/v3"
    cache_path: str = ".cache/virustotal.sqlite"
    cache_ttl_hours: float = Field(default=24.0, gt=0)
    rate_limit_per_minute: int = Field(default=4, ge=1, le=1000)
    timeout_seconds: float = Field(default=15.0, gt=0, le=120)
    retries: int = Field(default=1, ge=0, le=5)


class GeoIpSettings(_Model):
    """Offline GeoIP from a local database; no web service is contacted."""
    enabled: bool = False
    database_path: str = ""
    provider: str = "maxmind"


class EnrichmentSettings(_Model):
    offline: bool = True
    rdap_base_url: str = "https://rdap.org/domain/{domain}"
    cache_path: str = ".cache/rdap.sqlite"
    rate_limit_per_second: float = Field(default=1.0, gt=0)
    timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    retries: int = Field(default=2, ge=0, le=10)
    intel_files: list[str] = Field(default_factory=list)
    virustotal: VirusTotalSettings = VirusTotalSettings()
    geoip: GeoIpSettings = GeoIpSettings()


class ExportSettings(_Model):
    min_score: float = Field(default=65.0, ge=0, le=100)
    rpz_ttl: int = Field(default=300, ge=30)
    rpz_soa: str = "localhost. root.localhost."
    require_review: bool = True


class ApiSettings(_Model):
    token_env: str = "DNSMON_API_TOKEN"
    allow_anonymous: bool = False
    page_size: int = Field(default=200, ge=1, le=1000)


class StorageSettings(_Model):
    directory: str = "data/store"
    chunk_size: int = Field(default=200_000, ge=1000)


class AppConfig(_Model):
    version: str = "2.0"
    app: AppSettings = AppSettings()
    ingest: IngestSettings = IngestSettings()
    detectors: DetectorsSettings = DetectorsSettings()
    allowlists: AllowlistSettings = AllowlistSettings()
    risk: RiskSettings = RiskSettings()
    enrichment: EnrichmentSettings = EnrichmentSettings()
    export: ExportSettings = ExportSettings()
    api: ApiSettings = ApiSettings()
    storage: StorageSettings = StorageSettings()

    @model_validator(mode="after")
    def _brands_are_allowlisted(self) -> "AppConfig":
        # A brand's own domain is never a typosquat; keeping this invariant in
        # one place stops config edits from introducing self-alerts.
        for brand in self.allowlists.brands:
            if brand not in self.allowlists.domains:
                self.allowlists.domains.append(brand)
        return self

    def hash(self) -> str:
        """Stable hash used as part of Streamlit / benchmark cache keys."""
        payload = self.model_dump_json(exclude_none=True).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()[:16]


def _deep_merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def _defaults() -> dict:
    return AppConfig().model_dump(mode="python")


def load_config(path: str | os.PathLike | None = None) -> AppConfig:
    """Load and validate YAML configuration.

    Search order: explicit ``path`` -> ``$DNSMON_CONFIG`` -> ``config.yaml``
    next to this module.  A missing file falls back to validated defaults so
    the offline demo still runs.
    """
    if path is None:
        path = os.environ.get("DNSMON_CONFIG") or DEFAULT_CONFIG_PATH
    path = Path(path)
    if not path.exists():
        return AppConfig()

    with path.open("r", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"{path}: top-level YAML value must be a mapping")

    merged = _deep_merge(_defaults(), raw)
    try:
        return AppConfig.model_validate(merged)
    except Exception as exc:  # pydantic's message already names the field
        raise ValueError(f"Invalid configuration in {path}: {exc}") from exc


@lru_cache(maxsize=8)
def _cached(path_str: str, mtime_ns: int) -> AppConfig:
    del mtime_ns  # cache key only
    return load_config(path_str)


def get_config(path: str | os.PathLike | None = None) -> AppConfig:
    """Cached loader for hot paths (dashboard, API, CLI)."""
    resolved = Path(path or os.environ.get("DNSMON_CONFIG") or DEFAULT_CONFIG_PATH)
    if not resolved.exists():
        return AppConfig()
    return _cached(str(resolved), resolved.stat().st_mtime_ns)


if __name__ == "__main__":
    cfg = get_config()
    print(f"config version {cfg.version}  hash={cfg.hash()}")
    print(f"brands={len(cfg.allowlists.brands)} allowlisted_domains={len(cfg.allowlists.domains)}")
    print(f"detectors enabled={sum(getattr(cfg.detectors, d).enabled for d in ('dga','tunneling','beaconing','nxdomain_spike','typosquat','fast_flux','newly_registered','doh_evasion'))}/8")
