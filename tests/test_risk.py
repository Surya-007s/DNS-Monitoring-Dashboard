import pandas as pd

from risk import (
    apply_verdicts, build_incidents, compute_host_risk,
    generate_executive_summary, host_alert_timeline, host_tactic_summary,
    incident_alert_timeline, risk_formula_text, verdict_allowlist,
)


def _alerts(rows):
    base = {
        "alert_id": "ALT-0001", "fingerprint": "fp1", "timestamp": pd.Timestamp("2026-01-01T00:00:00"),
        "detector": "dga", "severity_score": 90.0, "severity_label": "Critical",
        "src_ip": "10.0.0.1", "domain": "bad.example.com",
        "registrable_domain": "example.com", "reason": "test",
        "mitre_id": "T1568.002", "mitre_name": "", "tactic": "",
        "evidence": "{}",
    }
    out = []
    for i, row in enumerate(rows):
        item = dict(base)
        item.update(row)
        item["alert_id"] = row.get("alert_id", f"ALT-{i + 1:04d}")
        item["fingerprint"] = row.get("fingerprint", f"fp{i + 1}")
        out.append(item)
    return pd.DataFrame(out)


def test_risk_uses_reliability_and_tactics(cfg):
    alerts = _alerts([
        {"detector": "dga", "severity_score": 90, "mitre_id": "T1568.002"},
        {"detector": "tunneling", "severity_score": 90, "mitre_id": "T1071.004"},
        {"detector": "nxdomain_spike", "severity_score": 70, "mitre_id": "T1590.002"},
    ])
    risk = compute_host_risk(alerts, cfg)
    assert len(risk) == 1
    row = risk.iloc[0]
    assert row["n_detectors"] == 3
    assert "Reconnaissance" in row["tactics"]
    assert row["risk_score"] > 85.5  # base + corroboration + progression
    assert row["risk_label"] in {"High", "Critical"}


def test_incidents_split_on_quiet_gap(cfg):
    alerts = _alerts([
        {"timestamp": pd.Timestamp("2026-01-01T00:00:00")},
        {"timestamp": pd.Timestamp("2026-01-01T00:10:00")},
        {"timestamp": pd.Timestamp("2026-01-01T03:00:00")},
    ])
    incidents = build_incidents(alerts, cfg)
    assert len(incidents) == 2
    assert incidents.iloc[0]["n_alerts"] == 2
    assert incidents.iloc[0]["incident_id"] == "INC-0001"


def test_verdicts_suppress_and_allowlist():
    alerts = _alerts([{"fingerprint": "fp1"}, {"fingerprint": "fp2", "alert_id": "ALT-0002"}])
    verdicts = pd.DataFrame([
        {"fingerprint": "fp1", "verdict": "false_positive", "domain": "bad.example.com"},
    ])
    remaining, suppressed = apply_verdicts(alerts, verdicts)
    assert suppressed == 1
    assert len(remaining) == 1
    assert verdict_allowlist(verdicts) == ["bad.example.com"]


def test_executive_summary_mentions_incidents(cfg):
    alerts = _alerts([{}])
    risk = compute_host_risk(alerts, cfg)
    incidents = build_incidents(alerts, cfg)
    summary = generate_executive_summary(pd.DataFrame({"src_ip": ["10.0.0.1"]}), alerts, risk, incidents)
    assert "1 incident" in summary


def test_host_tactic_summary_and_timeline(cfg):
    alerts = _alerts([
        {"detector": "dga", "mitre_id": "T1568.002", "timestamp": pd.Timestamp("2026-01-01T00:10:00")},
        {"detector": "nxdomain_spike", "mitre_id": "T1590.002", "timestamp": pd.Timestamp("2026-01-01T00:00:00")},
        {"detector": "tunneling", "mitre_id": "T1071.004", "timestamp": pd.Timestamp("2026-01-01T00:05:00")},
    ])
    summary = host_tactic_summary(alerts, "10.0.0.1")
    assert list(summary["tactic"]) == ["Reconnaissance", "Command and Control"]
    assert summary["n_alerts"].sum() == 3

    timeline = host_alert_timeline(alerts, "10.0.0.1")
    assert timeline["timestamp"].is_monotonic_increasing
    assert host_alert_timeline(alerts, "10.9.9.9").empty


def test_incident_timeline_returns_only_incident_alerts(cfg):
    alerts = _alerts([
        {"timestamp": pd.Timestamp("2026-01-01T00:00:00")},
        {"timestamp": pd.Timestamp("2026-01-01T00:10:00")},
        {"timestamp": pd.Timestamp("2026-01-01T04:00:00")},
    ])
    incidents = build_incidents(alerts, cfg)
    first = incident_alert_timeline(alerts, incidents.iloc[0])
    assert len(first) == 2
    assert first["alert_id"].tolist() == ["ALT-0001", "ALT-0002"]


def test_empty_inputs_and_verdict_helpers(cfg):
    empty = pd.DataFrame()
    assert compute_host_risk(empty, cfg).empty
    assert build_incidents(empty, cfg).empty
    assert host_tactic_summary(empty, "10.0.0.1").empty

    alerts = _alerts([{}])
    remaining, suppressed = apply_verdicts(alerts, empty)
    assert suppressed == 0 and len(remaining) == 1
    assert verdict_allowlist(empty) == []
    assert "Risk =" in risk_formula_text()

    summary = generate_executive_summary(
        pd.DataFrame({"src_ip": ["10.0.0.1"]}), empty, empty, None
    )
    assert "No detector" in summary

