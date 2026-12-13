"""Tests for the optional VirusTotal / GeoIP integration.

All tests run offline: HTTP is monkeypatched, so no request can escape even if
a real API key happens to be present in the environment.
"""

import httpx
import pytest

from threat_intel import (
    STATUS_NOT_FOUND, STATUS_RATE_LIMITED, STATUS_UNAVAILABLE, VirusTotal, GeoIP,
    normalise_vt, virustotal_url,
)


def _local_cfg(cfg, tmp_path, enabled=True, key_env="VT_TEST_KEY"):
    local = cfg.model_copy(deep=True)
    local.enrichment.virustotal.enabled = enabled
    local.enrichment.virustotal.api_key_env = key_env
    local.enrichment.virustotal.cache_path = str(tmp_path / "vt.sqlite")
    return local


class _FakeResponse:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


def test_disabled_integration_makes_no_network_call(cfg, tmp_path, monkeypatch):
    local = _local_cfg(cfg, tmp_path, enabled=False)

    def _explode(*args, **kwargs):
        raise AssertionError("network call attempted while disabled")

    monkeypatch.setattr(httpx, "get", _explode)
    client = VirusTotal(local)
    result = client.lookup_domain("evil.example.com")
    assert result["status"] == STATUS_UNAVAILABLE
    assert client.available() is False
    assert client.status()["state"] == "disabled"


def test_missing_key_is_reported_without_lookup(cfg, tmp_path, monkeypatch):
    local = _local_cfg(cfg, tmp_path, enabled=True, key_env="VT_DEFINITELY_UNSET")
    monkeypatch.delenv("VT_DEFINITELY_UNSET", raising=False)
    monkeypatch.setattr(httpx, "get", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network")))
    client = VirusTotal(local)
    assert client.status()["state"] == "no_key"
    assert client.lookup_domain("example.com")["status"] == STATUS_UNAVAILABLE


def test_normalise_parses_stats_and_real_engine_rows():
    payload = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 6, "suspicious": 1, "harmless": 60,
                    "undetected": 10, "timeout": 0,
                },
                "categories": {"engineA": "phishing", "engineB": "phishing"},
                "reputation": -42,
                "total_votes": {"harmless": 2, "malicious": 9},
                "last_analysis_results": {
                    "EngineZ": {"category": "malicious", "result": "phishing", "method": "blacklist"},
                    "EngineA": {"category": "harmless", "result": "clean", "method": "blacklist"},
                },
            }
        }
    }
    out = normalise_vt(payload, kind="domain")
    assert out["status"] == "ok"
    assert out["malicious"] == 6
    assert out["suspicious"] == 1
    assert out["total_engines"] == 77
    assert out["ratio"] == "7/77"
    assert out["verdict"] == "malicious"
    assert out["categories"] == ["phishing"]
    # Flagged engines sort first; only real payload entries are returned.
    assert [e["engine"] for e in out["engines"]] == ["EngineZ", "EngineA"]


def test_lookup_parses_payload_and_caches(cfg, tmp_path, monkeypatch):
    local = _local_cfg(cfg, tmp_path)
    monkeypatch.setenv("VT_TEST_KEY", "dummy-key")

    calls = {"n": 0}

    def _fake_get(url, **kwargs):
        calls["n"] += 1
        assert kwargs["headers"]["x-apikey"] == "dummy-key"
        return _FakeResponse(200, {
            "data": {"attributes": {
                "last_analysis_stats": {"malicious": 0, "suspicious": 0,
                                        "harmless": 70, "undetected": 1},
                "last_analysis_results": {"E1": {"category": "harmless", "result": "clean"}},
            }}
        })

    monkeypatch.setattr(httpx, "get", _fake_get)
    client = VirusTotal(local)
    first = client.lookup_domain("example.com")
    assert first["status"] == "ok"
    assert first["verdict"] == "clean"
    assert first["cached"] is False

    second = client.lookup_domain("example.com")
    assert second["cached"] is True
    assert calls["n"] == 1  # served from the SQLite cache


def test_not_found_and_rate_limit_are_explicit(cfg, tmp_path, monkeypatch):
    local = _local_cfg(cfg, tmp_path)
    monkeypatch.setenv("VT_TEST_KEY", "dummy-key")

    monkeypatch.setattr(httpx, "get", lambda *a, **k: _FakeResponse(404, {"error": {}}))
    assert VirusTotal(local).lookup_domain("nope.example")["status"] == STATUS_NOT_FOUND

    local2 = _local_cfg(cfg, tmp_path, key_env="VT_TEST_KEY2")
    local2.enrichment.virustotal.cache_path = str(tmp_path / "vt2.sqlite")
    monkeypatch.setenv("VT_TEST_KEY2", "dummy-key")
    monkeypatch.setattr(httpx, "get", lambda *a, **k: _FakeResponse(429, {}))
    assert VirusTotal(local2).lookup_domain("slow.example")["status"] == STATUS_RATE_LIMITED


def test_transport_failure_returns_error_state(cfg, tmp_path, monkeypatch):
    local = _local_cfg(cfg, tmp_path)
    monkeypatch.setenv("VT_TEST_KEY", "dummy-key")

    def _timeout(*args, **kwargs):
        raise httpx.TimeoutException("timed out")

    monkeypatch.setattr(httpx, "get", _timeout)
    result = VirusTotal(local).lookup_domain("timeout.example")
    assert result["status"] == "error"


def test_geoip_unavailable_by_default(cfg):
    geo = GeoIP(cfg)
    assert geo.available() is False
    out = geo.lookup("8.8.8.8")
    assert out["status"] == STATUS_UNAVAILABLE
    assert out["source"] == "geoip"


def test_virustotal_urls():
    assert virustotal_url("example.com") == "https://www.virustotal.com/gui/domain/example.com"
    assert virustotal_url("8.8.8.8") == "https://www.virustotal.com/gui/ip-address/8.8.8.8"


def test_ip_lookup_rejects_non_ip(cfg, tmp_path):
    local = _local_cfg(cfg, tmp_path)
    assert VirusTotal(local).lookup_ip("not-an-ip")["status"] == STATUS_UNAVAILABLE
