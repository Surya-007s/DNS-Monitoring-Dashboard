import pandas as pd
import pytest
from fastapi.testclient import TestClient

from storage import build_store


@pytest.fixture
def client(tmp_path, synthetic, alerts, monkeypatch):
    store_dir = tmp_path / "store"
    build_store(synthetic.head(200), alerts.head(10), store_dir)
    monkeypatch.setenv("DNSMON_STORE", str(store_dir))
    monkeypatch.setenv("DNSMON_API_TOKEN", "test-token")
    import api
    return TestClient(api.app)


def test_health_is_public(client):
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["events"] == 200


def test_alerts_requires_token(client):
    assert client.get("/alerts").status_code == 401
    assert client.get("/alerts", headers={"X-API-Key": "wrong"}).status_code == 401


def test_alerts_with_token_and_filters(client):
    response = client.get("/alerts", headers={"Authorization": "Bearer test-token"})
    assert response.status_code == 200
    body = response.json()
    assert body["count"] >= 1
    assert "severity_score" in body["items"][0]

    one = body["items"][0]
    filtered = client.get(
        "/alerts",
        params={"detector": one["detector"], "limit": 5},
        headers={"X-API-Key": "test-token"},
    )
    assert filtered.status_code == 200
    assert all(item["detector"] == one["detector"] for item in filtered.json()["items"])


def test_alert_detail_404(client):
    response = client.get("/alerts/ALT-9999", headers={"X-API-Key": "test-token"})
    assert response.status_code == 404


def test_stats_hosts_incidents(client):
    headers = {"X-API-Key": "test-token"}
    stats = client.get("/stats", headers=headers).json()
    assert stats["summary"]["alerts"] >= 1
    assert stats["by_detector"]

    hosts = client.get("/hosts", headers=headers).json()
    assert hosts["items"]

    incidents = client.get("/incidents", headers=headers).json()
    assert isinstance(incidents["items"], list)
