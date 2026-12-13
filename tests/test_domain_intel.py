"""Tests for the Domain Detail analytics helpers (domain_intel.py)."""

import pandas as pd

from domain_intel import (
    alert_matches_domain, build_assessment, domain_alerts, domain_hosts,
    domain_rows, domain_stats, query_breakdown, related_domains,
    response_ip_summary, top_subdomains,
)


def _alert(**overrides):
    base = {
        "alert_id": "ALT-0001",
        "fingerprint": "fp1",
        "timestamp": pd.Timestamp("2026-01-01T00:10:00"),
        "detector": "dga",
        "severity_score": 82.0,
        "severity_label": "High",
        "src_ip": "10.0.0.1",
        "domain": "bad.example.com",
        "registrable_domain": "example.com",
        "reason": "high entropy label",
        "mitre_id": "T1568.002",
        "mitre_name": "Domain Generation Algorithms",
        "tactic": "Command and Control",
        "evidence": "{}",
    }
    base.update(overrides)
    return base


def _alerts(*rows):
    return pd.DataFrame(rows or [_alert()])


def _raw(events_factory):
    return events_factory([
        {"query_name": "bad.example.com", "src_ip": "10.0.0.1",
         "response_code": "NXDOMAIN", "response_ip": "1.2.3.4",
         "timestamp": pd.Timestamp("2026-01-01T00:00:00")},
        {"query_name": "bad.example.com", "src_ip": "10.0.0.2",
         "response_code": "NOERROR", "response_ip": "1.2.3.4",
         "timestamp": pd.Timestamp("2026-01-01T00:05:00")},
        {"query_name": "www.example.com", "src_ip": "10.0.0.1",
         "response_code": "NOERROR", "response_ip": "5.6.7.8",
         "timestamp": pd.Timestamp("2026-01-01T00:07:00")},
        {"query_name": "other.example.net", "src_ip": "10.0.0.9",
         "response_code": "NOERROR", "response_ip": "1.2.3.4",
         "timestamp": pd.Timestamp("2026-01-01T00:09:00")},
    ])


def test_alert_matching_uses_registrable_domain():
    row = pd.Series({"domain": "beacon.c2.example.com",
                     "registrable_domain": "example.com"})
    assert alert_matches_domain(row, "example.com")
    assert alert_matches_domain(row, "beacon.c2.example.com")
    assert not alert_matches_domain(row, "other.com")


def test_domain_stats_counts_real_rows(events_factory):
    raw = _raw(events_factory)
    alerts = _alerts()
    stats = domain_stats(raw, alerts, "example.com")
    assert stats["total_queries"] == 3
    assert stats["hosts"] == 2
    assert stats["alerts"] == 1
    assert stats["detectors"] == ["dga"]
    assert stats["max_severity"] == "High"
    assert stats["risk_score"] > 0
    assert stats["first_seen"] == pd.Timestamp("2026-01-01T00:00:00")
    assert stats["last_seen"] == pd.Timestamp("2026-01-01T00:07:00")
    assert 33 <= stats["nxdomain_rate"] <= 34


def test_domain_stats_handles_empty_inputs(events_factory):
    empty_raw = events_factory([])
    stats = domain_stats(empty_raw, pd.DataFrame(), "example.com")
    assert stats["total_queries"] == 0
    assert stats["alerts"] == 0
    assert stats["first_seen"] is None
    assert stats["max_severity"] == ""


def test_domain_alerts_isolates_domain(events_factory):
    alerts = _alerts(
        _alert(alert_id="A1", domain="bad.example.com", registrable_domain="example.com"),
        _alert(alert_id="A2", domain="evil.other.net", registrable_domain="other.net"),
    )
    picked = domain_alerts(alerts, "example.com")
    assert picked["alert_id"].tolist() == ["A1"]


def test_query_breakdown_and_summaries(events_factory):
    raw = _raw(events_factory)
    breakdown = query_breakdown(raw, "example.com")
    assert int(breakdown["record_types"].sum()) == 3
    assert int(breakdown["responses"].get("NXDOMAIN", 0)) == 1

    top = top_subdomains(raw, "example.com")
    assert top.iloc[0]["query_name"] == "bad.example.com"
    assert int(top.iloc[0]["queries"]) == 2

    ips = response_ip_summary(raw, "example.com")
    assert set(ips["response_ip"]) == {"1.2.3.4", "5.6.7.8"}


def test_related_hosts_merge_alerts_and_risk(events_factory):
    raw = _raw(events_factory)
    alerts = _alerts()
    hosts = domain_hosts(raw, alerts, "example.com")
    row = hosts[hosts["src_ip"] == "10.0.0.1"].iloc[0]
    assert int(row["queries"]) == 2
    assert int(row["n_alerts"]) == 1
    assert row["max_severity"] == "High"
    assert row["risk_score"] > 0
    assert "dga" in row["detectors"]

    quiet = hosts[hosts["src_ip"] == "10.0.0.2"].iloc[0]
    assert int(quiet["n_alerts"]) == 0
    assert quiet["risk_score"] == 0


def test_related_hosts_empty(events_factory):
    hosts = domain_hosts(events_factory([]), pd.DataFrame(), "example.com")
    assert hosts.empty
    assert list(hosts.columns) == ["src_ip", "queries", "first_seen", "last_seen",
                                   "n_alerts", "max_severity", "risk_score", "detectors"]


def test_related_domains_share_response_ip(events_factory):
    raw = _raw(events_factory)
    related = related_domains(raw, "example.com")
    assert "example.net" in related["registrable_domain"].tolist()
    assert "example.com" not in related["registrable_domain"].tolist()


def test_related_domains_empty_without_ips(events_factory):
    raw = events_factory([{"query_name": "x.example.com", "response_ip": ""}])
    assert related_domains(raw, "example.com").empty


def test_domain_rows_filters_exactly(events_factory):
    raw = _raw(events_factory)
    assert len(domain_rows(raw, "example.com")) == 3
    assert len(domain_rows(raw, "example.net")) == 1


def test_assessment_escalates_only_on_real_evidence():
    clean = build_assessment({"alerts": 0, "detectors": [], "max_severity": "",
                              "risk_score": 0, "total_queries": 10, "hosts": 2})
    assert clean["level"] == "clean"
    assert "no detector findings" in clean["body"].lower()

    flagged = build_assessment({"alerts": 1, "detectors": ["dga"],
                                "max_severity": "High", "risk_score": 61,
                                "total_queries": 30, "hosts": 4})
    assert flagged["level"] == "high"
    assert "DGA Domain" in flagged["body"]

    escalated = build_assessment(
        {"alerts": 1, "detectors": ["dga"], "max_severity": "High",
         "risk_score": 61, "total_queries": 30, "hosts": 4},
        vt={"status": "ok", "verdict": "malicious", "ratio": "9/70"},
    )
    assert escalated["level"] == "critical"
    assert "VirusTotal" in escalated["body"]


def test_assessment_ignores_unavailable_virustotal():
    out = build_assessment(
        {"alerts": 0, "detectors": [], "max_severity": "", "risk_score": 0,
         "total_queries": 1, "hosts": 1},
        vt={"status": "unavailable", "verdict": "unknown"},
    )
    assert out["level"] == "clean"
    assert "VirusTotal" not in out["body"]
