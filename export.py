"""
export.py
=========
Response and integration exports (FR-08, week 10).

  * RPZ zone file (with review gate, confidence threshold and allowlist check)
  * plain domain blocklist
  * CEF / syslog lines for ArcSight / Splunk / Wazuh
  * JSON-lines
  * Splunk HEC payload
  * Elasticsearch bulk payload
  * minimal STIX 2.1 indicator bundle

Nothing here changes the detection pipeline; exports are a pure function of
the alerts table plus config.  The RPZ exporter refuses to emit unless the
caller passes ``approved=True`` when ``export.require_review`` is true, which
keeps a dashboard button from silently pushing a blocklist.

CLI:
    python export.py --input data/store/alerts.parquet --format rpz --out out.rpz --approve
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from common import is_ip, registrable_domain


class ReviewRequired(RuntimeError):
    pass


def _cfg(config):
    if config is not None:
        return config
    from config import get_config
    return get_config()


def _eligible_domains(alerts: pd.DataFrame, min_score: float,
                      allowlist: set[str]) -> list[str]:
    if alerts is None or alerts.empty:
        return []
    frame = alerts[pd.to_numeric(alerts["severity_score"], errors="coerce") >= min_score]
    domains: set[str] = set()
    for value in frame["domain"].dropna().astype(str):
        for part in value.split(";"):
            part = part.strip().lower().rstrip(".")
            if not part or is_ip(part):
                continue
            reg = registrable_domain(part) or part
            if "." not in reg:
                continue
            if reg in allowlist or part in allowlist:
                continue
            # Block the exact name that was observed.  For DGA/typosquat alerts
            # this is already the registrable domain; for a beacon or tunnel
            # under a legitimate parent it keeps the response narrowly scoped
            # instead of taking out the whole registrable domain.
            domains.add(part)
    return sorted(domains)


def export_rpz(alerts: pd.DataFrame, config=None, min_score: float | None = None,
               approved: bool = False, allowlist: list[str] | None = None) -> str:
    """Build an RPZ zone file.  Raises ReviewRequired unless approved."""
    cfg = _cfg(config)
    if cfg.export.require_review and not approved:
        raise ReviewRequired("RPZ export requires explicit analyst approval (approved=True)")

    min_score = cfg.export.min_score if min_score is None else min_score
    allow = {d.lower().rstrip(".") for d in (allowlist or [])}
    allow.update(d.lower().rstrip(".") for d in cfg.allowlists.domains)
    domains = _eligible_domains(alerts, min_score, allow)

    lines = [
        f"$TTL {cfg.export.rpz_ttl}",
        f"@ IN SOA {cfg.export.rpz_soa} (",
        "  2026010101 ; serial",
        "  3600       ; refresh",
        "  600        ; retry",
        "  86400      ; expire",
        f"  {cfg.export.rpz_ttl} )",
        "  IN NS localhost.",
        "; DNS Security Monitoring Dashboard - generated RPZ",
        f"; generated {datetime.now(timezone.utc).isoformat()}",
        f"; policy threshold: severity >= {min_score}",
    ]
    for domain in domains:
        lines.append(f"{domain}. CNAME .")
        lines.append(f"*.{domain}. CNAME .")
    text = "\n".join(lines) + "\n"
    validate_rpz(text)
    return text


def validate_rpz(text: str) -> bool:
    """Cheap structural validation for generated zone files."""
    if "$TTL" not in text or "SOA" not in text or "NS" not in text:
        raise ValueError("RPZ zone is missing $TTL/SOA/NS records")
    in_soa = False
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.split(";", 1)[0].strip()
        if not stripped:
            continue
        if stripped.startswith("$"):
            if not stripped.startswith("$TTL"):
                raise ValueError(f"line {number}: unsupported directive")
            continue
        if "SOA" in stripped:
            in_soa = True
            continue
        if in_soa:
            if ")" in stripped:
                in_soa = False
            continue
        if stripped.startswith("@") or stripped.upper().startswith("IN "):
            continue
        if not re.match(r"^(\*\.)?[A-Za-z0-9_.-]+\.\s+(CNAME|A)\s+\S+$", stripped):
            raise ValueError(f"line {number}: invalid RPZ record: {stripped!r}")
    return True


def export_blocklist(alerts: pd.DataFrame, config=None, min_score: float | None = None,
                     allowlist: list[str] | None = None) -> str:
    cfg = _cfg(config)
    min_score = cfg.export.min_score if min_score is None else min_score
    allow = {d.lower().rstrip(".") for d in (allowlist or [])}
    allow.update(d.lower().rstrip(".") for d in cfg.allowlists.domains)
    domains = _eligible_domains(alerts, min_score, allow)
    return "\n".join(domains) + ("\n" if domains else "")


def _cef_escape(value) -> str:
    return (
        str(value).replace("\\", "\\\\").replace("|", "\\|")
        .replace("=", "\\=").replace("\n", "\\n").replace("\r", "")
    )


def export_cef(alerts: pd.DataFrame, config=None, min_score: float | None = None) -> str:
    """One CEF line per (alert, host) for SIEM ingestion."""
    cfg = _cfg(config)
    min_score = cfg.export.min_score if min_score is None else min_score
    if alerts is None or alerts.empty:
        return ""
    frame = alerts[pd.to_numeric(alerts["severity_score"], errors="coerce") >= min_score]
    lines = []
    for _, row in frame.iterrows():
        hosts = [h.strip() for h in str(row.get("src_ip", "")).split(";") if h.strip()]
        for host in hosts or [""]:
            extension = {
                "src": host,
                "dhost": row.get("domain", ""),
                "cs1Label": "MITRE Technique",
                "cs1": row.get("mitre_id", ""),
                "cs2Label": "Detector",
                "cs2": row.get("detector", ""),
                "cs3Label": "Fingerprint",
                "cs3": row.get("fingerprint", ""),
                "msg": row.get("reason", ""),
            }
            ext = " ".join(f"{k}={_cef_escape(v)}" for k, v in extension.items() if v != "")
            lines.append(
                "CEF:0|CyArt Tech|DNS Security Monitoring Dashboard|2.0|"
                f"{_cef_escape(row.get('detector', ''))}|"
                f"{_cef_escape(row.get('reason', ''))}|"
                f"{float(row.get('severity_score', 0)):.0f}|{ext}"
            )
    return "\n".join(lines) + ("\n" if lines else "")


def _alert_doc(row) -> dict:
    return {
        "alert_id": str(row.get("alert_id", "")),
        "fingerprint": str(row.get("fingerprint", "")),
        "timestamp": str(row.get("timestamp", "")),
        "detector": str(row.get("detector", "")),
        "severity_score": float(row.get("severity_score", 0)),
        "severity_label": str(row.get("severity_label", "")),
        "src_ip": str(row.get("src_ip", "")),
        "domain": str(row.get("domain", "")),
        "registrable_domain": str(row.get("registrable_domain", "")),
        "reason": str(row.get("reason", "")),
        "mitre_id": str(row.get("mitre_id", "")),
        "mitre_name": str(row.get("mitre_name", "")),
        "tactic": str(row.get("tactic", "")),
        "evidence": str(row.get("evidence", "")),
    }


def export_json_lines(alerts: pd.DataFrame, config=None, min_score: float | None = None) -> str:
    cfg = _cfg(config)
    min_score = cfg.export.min_score if min_score is None else min_score
    if alerts is None or alerts.empty:
        return ""
    frame = alerts[pd.to_numeric(alerts["severity_score"], errors="coerce") >= min_score]
    if frame.empty:
        return ""
    lines = [json.dumps(_alert_doc(row), default=str) for _, row in frame.iterrows()]
    return "\n".join(lines) + ("\n" if lines else "")


def export_splunk_hec(alerts: pd.DataFrame, config=None, min_score: float | None = None) -> str:
    """JSON array suitable for POSTing to /services/collector/event."""
    cfg = _cfg(config)
    min_score = cfg.export.min_score if min_score is None else min_score
    if alerts is None or alerts.empty:
        return "[]"
    frame = alerts[pd.to_numeric(alerts["severity_score"], errors="coerce") >= min_score]
    payload = [
        {"sourcetype": "dnsmon:alert", "source": "dns-security-monitoring", "event": _alert_doc(row)}
        for _, row in frame.iterrows()
    ]
    return json.dumps(payload, default=str)


def export_elastic_bulk(alerts: pd.DataFrame, index: str = "dnsmon-alerts",
                        config=None, min_score: float | None = None) -> str:
    cfg = _cfg(config)
    min_score = cfg.export.min_score if min_score is None else min_score
    if alerts is None or alerts.empty:
        return ""
    frame = alerts[pd.to_numeric(alerts["severity_score"], errors="coerce") >= min_score]
    lines = []
    for _, row in frame.iterrows():
        doc = _alert_doc(row)
        lines.append(json.dumps({"index": {"_index": index, "_id": doc["fingerprint"]}}))
        lines.append(json.dumps(doc, default=str))
    return "\n".join(lines) + ("\n" if lines else "")


def export_stix(alerts: pd.DataFrame, config=None, min_score: float | None = None) -> str:
    """Minimal STIX 2.1 bundle of domain-name indicators."""
    cfg = _cfg(config)
    min_score = cfg.export.min_score if min_score is None else min_score
    allow = {d.lower() for d in cfg.allowlists.domains}
    domains = _eligible_domains(alerts, min_score, allow)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    objects = []
    for i, domain in enumerate(domains, start=1):
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{abs(hash(domain)):032x}"[:44],
            "created": now,
            "modified": now,
            "name": domain,
            "pattern": f"[domain-name:value = '{domain}']",
            "pattern_type": "stix",
            "valid_from": now,
            "labels": ["malicious-activity"],
            "confidence": 70,
            "x_dnsmon_domain": domain,
        })
    return json.dumps({
        "type": "bundle",
        "id": f"bundle--{abs(hash(tuple(domains))):032x}"[:44],
        "objects": objects,
    }, indent=2)


def export_bundle(alerts: pd.DataFrame, config=None, min_score: float | None = None,
                  approved: bool = False) -> dict[str, str]:
    return {
        "rpz": export_rpz(alerts, config, min_score, approved=approved),
        "blocklist": export_blocklist(alerts, config, min_score),
        "cef": export_cef(alerts, config, min_score),
        "json": export_json_lines(alerts, config, min_score),
        "splunk_hec": export_splunk_hec(alerts, config, min_score),
        "elastic_bulk": export_elastic_bulk(alerts, config=config, min_score=min_score),
        "stix": export_stix(alerts, config, min_score),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default="data/store/alerts.parquet")
    parser.add_argument("--format", default="rpz",
                        choices=["rpz", "blocklist", "cef", "json", "splunk", "elastic", "stix"])
    parser.add_argument("--out", default="")
    parser.add_argument("--min-score", type=float, default=None)
    parser.add_argument("--approve", action="store_true")
    args = parser.parse_args()

    alerts = pd.read_parquet(args.input)
    builders = {
        "rpz": lambda: export_rpz(alerts, min_score=args.min_score, approved=args.approve),
        "blocklist": lambda: export_blocklist(alerts, min_score=args.min_score),
        "cef": lambda: export_cef(alerts, min_score=args.min_score),
        "json": lambda: export_json_lines(alerts, min_score=args.min_score),
        "splunk": lambda: export_splunk_hec(alerts, min_score=args.min_score),
        "elastic": lambda: export_elastic_bulk(alerts, min_score=args.min_score),
        "stix": lambda: export_stix(alerts, min_score=args.min_score),
    }
    text = builders[args.format]()
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"Wrote {args.format} export to {args.out}")
    else:
        print(text)


if __name__ == "__main__":
    main()
