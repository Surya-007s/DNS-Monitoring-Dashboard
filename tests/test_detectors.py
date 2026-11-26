import json

import pandas as pd
import pytest

from config import get_config
from detectors import (
    dedupe_alerts,
    detect_beaconing,
    detect_dga,
    detect_doh_evasion,
    detect_fast_flux,
    detect_newly_registered_domain,
    detect_typosquatting,
    detect_tunneling,
    run_all_detectors,
)


def _series(events_factory, n, **kwargs):
    return events_factory([
        {**kwargs, "timestamp": pd.Timestamp("2026-01-01T00:00:00") + pd.Timedelta(seconds=60 * i)}
        for i in range(n)
    ])


def test_perfect_beacon_is_detected(events_factory, cfg):
    df = _series(events_factory, 20, query_name="beacon.example.com", response_code="NOERROR")
    alerts = detect_beaconing(df, config=cfg)
    assert not alerts.empty
    evidence = json.loads(alerts.iloc[0]["evidence"])
    assert evidence["coefficient_of_variation"] == 0.0
    assert evidence["n_queries"] == 20


def test_dga_does_not_flag_popular_domains(events_factory, cfg):
    """F6: the old heuristic flagged ~11% of real popular names."""
    popular = list(cfg.allowlists.domains)[:65]
    df = events_factory([
        {"query_name": domain, "response_code": "NXDOMAIN"}
        for domain in popular
    ])
    alerts = detect_dga(df, config=cfg)
    assert alerts.empty, alerts[["domain", "severity_score"]].to_string()


def test_dga_flags_random_label(events_factory, cfg):
    df = events_factory([
        {"query_name": "x8f3kd92mz1q.com", "response_code": "NXDOMAIN"},
    ])
    alerts = detect_dga(df, config=cfg)
    assert not alerts.empty


def test_typosquat_benign_lookalikes(events_factory, cfg):
    """F5: legitimate names one edit from a brand must not be Critical."""
    benign = [
        "case.com", "phase.com", "apply.com", "ample.com", "gitlab.com",
        "github.io", "apple.co", "google.co.uk", "amazon.in",
        "chase.net", "google.co.in", "amazon.co.uk", "okta.com",
        "auth0.com", "splunk.com", "elastic.co", "wazuh.com",
    ]
    df = events_factory([{"query_name": domain} for domain in benign])
    alerts = detect_typosquatting(df, config=cfg)
    assert len(alerts) <= 1, alerts[["domain", "reason"]].to_string()


@pytest.mark.parametrize("domain,match_type", [
    ("paypa1.com", "homoglyph"),
    ("micr0soft.com", "homoglyph"),
    ("g00gle.com", "homoglyph"),
    ("githup.com", "edit_distance"),
    ("paypal-secure.com", "combosquat"),
    ("google.net", "tld_swap"),
])
def test_typosquat_match_types(events_factory, cfg, domain, match_type):
    df = events_factory([{"query_name": domain}])
    alerts = detect_typosquatting(df, config=cfg)
    assert not alerts.empty
    evidence = json.loads(alerts.iloc[0]["evidence"])
    assert evidence["match_type"] == match_type


def test_tunneling_detected(events_factory, cfg):
    rows = []
    for i in range(40):
        rows.append({
            "query_name": f"{'a' * 30}{i}.tunnel.example.net",
            "query_type": "TXT" if i % 2 else "NULL",
            "response_code": "NOERROR",
            "timestamp": pd.Timestamp("2026-01-01T00:00:00") + pd.Timedelta(seconds=2 * i),
        })
    alerts = detect_tunneling(events_factory(rows), config=cfg)
    assert not alerts.empty


def test_fast_flux_uses_all_answers(events_factory, cfg):
    rows = []
    for i in range(12):
        rows.append({
            "query_name": "flux.example.com",
            "response_code": "NOERROR",
            "response_ips": [f"10.1.0.{i * 3 + j}" for j in range(3)],
            "ttl": 60,
        })
    alerts = detect_fast_flux(events_factory(rows), config=cfg)
    assert not alerts.empty
    assert json.loads(alerts.iloc[0]["evidence"])["distinct_ips"] == 36


def test_nrd_unknown_age_never_alerts(events_factory, cfg):
    df = events_factory([{"query_name": "quiet.example.com"}])
    assert detect_newly_registered_domain(df, config=cfg).empty


def test_doh_watchlist(events_factory, cfg):
    df = events_factory([{"query_name": "dns.google"}])
    assert not detect_doh_evasion(df, config=cfg).empty


def test_known_poller_is_not_beaconing(events_factory, cfg):
    df = _series(events_factory, 20, query_name="time.windows.com")
    assert detect_beaconing(df, config=cfg).empty


def test_dedupe_same_host_domain_detector():
    df = pd.DataFrame([
        {"timestamp": pd.Timestamp("2026-01-01T00:00:00"), "detector": "dga",
         "src_ip": "10.0.0.1", "domain": "x.example.com", "registrable_domain": "example.com"},
        {"timestamp": pd.Timestamp("2026-01-01T00:05:00"), "detector": "dga",
         "src_ip": "10.0.0.1", "domain": "x.example.com", "registrable_domain": "example.com"},
        {"timestamp": pd.Timestamp("2026-01-01T02:00:00"), "detector": "dga",
         "src_ip": "10.0.0.1", "domain": "x.example.com", "registrable_domain": "example.com"},
    ])
    assert len(dedupe_alerts(df, window_minutes=30)) == 2


def test_allowlist_blocks_dga_and_typosquat(events_factory, cfg):
    df = events_factory([
        {"query_name": "google.com"}, {"query_name": "paypal.com"},
    ])
    alerts = run_all_detectors(df, config=cfg)
    assert alerts.empty
