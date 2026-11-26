import json

import pandas as pd
import pytest

from export import (
    ReviewRequired, export_blocklist, export_bundle, export_cef,
    export_elastic_bulk, export_json_lines, export_rpz, export_splunk_hec,
    export_stix, validate_rpz,
)


def _alerts():
    return pd.DataFrame([
        {
            "alert_id": "ALT-0001", "fingerprint": "fp1",
            "timestamp": pd.Timestamp("2026-01-01T00:00:00"),
            "detector": "dga", "severity_score": 90, "severity_label": "Critical",
            "src_ip": "10.0.0.1;10.0.0.2", "domain": "bad.example.com",
            "registrable_domain": "example.com", "reason": "bad | thing = yes",
            "mitre_id": "T1568.002", "mitre_name": "", "tactic": "Command and Control",
            "evidence": "{}",
        },
        {
            "alert_id": "ALT-0002", "fingerprint": "fp2",
            "timestamp": pd.Timestamp("2026-01-01T00:01:00"),
            "detector": "typosquat", "severity_score": 40, "severity_label": "Medium",
            "src_ip": "10.0.0.3", "domain": "google.com",
            "registrable_domain": "google.com", "reason": "allowlisted",
            "mitre_id": "T1583.001", "mitre_name": "", "tactic": "Resource Development",
            "evidence": "{}",
        },
    ])


def test_rpz_requires_review():
    with pytest.raises(ReviewRequired):
        export_rpz(_alerts(), min_score=0)


def test_rpz_is_valid_and_allowlist_aware():
    text = export_rpz(_alerts(), min_score=0, approved=True)
    assert validate_rpz(text)
    assert "bad.example.com. CNAME ." in text
    assert "*.bad.example.com. CNAME ." in text
    assert "google.com. CNAME ." not in text


def test_blocklist_skips_allowlist_and_single_labels():
    text = export_blocklist(_alerts(), min_score=0)
    assert "bad.example.com" in text
    assert "google.com" not in text


def test_cef_escapes_pipes_and_equals():
    text = export_cef(_alerts(), min_score=0)
    assert text.startswith("CEF:0|CyArt Tech|")
    assert "\\|" in text
    assert "\\=" in text
    assert len(text.strip().splitlines()) == 3  # 2 hosts for alert 1, 1 for alert 2


def test_json_splunk_elastic_stix():
    alerts = _alerts()
    lines = export_json_lines(alerts, min_score=0).strip().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["detector"] == "dga"

    splunk = json.loads(export_splunk_hec(alerts, min_score=0))
    assert len(splunk) == 2

    bulk = export_elastic_bulk(alerts, min_score=0).strip().splitlines()
    assert len(bulk) == 4

    stix = json.loads(export_stix(alerts, min_score=0))
    assert stix["type"] == "bundle"
    assert len(stix["objects"]) == 1


def test_bundle_keys_and_min_score():
    bundle = export_bundle(_alerts(), min_score=0, approved=True)
    assert set(bundle) == {"rpz", "blocklist", "cef", "json", "splunk_hec",
                           "elastic_bulk", "stix"}
    assert export_blocklist(_alerts(), min_score=95) == ""
    assert export_cef(_alerts(), min_score=95) == ""
    assert export_json_lines(_alerts(), min_score=95) == ""
    assert json.loads(export_splunk_hec(_alerts(), min_score=95)) == []
    assert json.loads(export_stix(_alerts(), min_score=95))["objects"] == []


def test_empty_inputs_are_safe():
    empty = pd.DataFrame()
    assert export_blocklist(empty) == ""
    assert export_cef(empty) == ""
    assert export_json_lines(empty) == ""
    assert export_elastic_bulk(empty) == ""
    assert export_rpz(empty, approved=True)


def test_invalid_rpz_is_rejected():
    with pytest.raises(ValueError, match="missing"):
        validate_rpz("not a zone")
    with pytest.raises(ValueError, match="invalid RPZ record"):
        validate_rpz("$TTL 300\n@ IN SOA x. y. (\n1 )\n IN NS localhost.\nthis is not a record\n")
