import pandas as pd
import pytest

from storage import Store, build_store


@pytest.fixture
def store(tmp_path, synthetic, alerts):
    top = alerts.sort_values("severity_score", ascending=False)
    return build_store(synthetic.head(500), top.head(30), tmp_path / "store")


def test_store_summary_and_queries(store):
    summary = store.summary()
    assert summary["events"] == 500
    assert summary["alerts"] > 0
    assert summary["hosts"] > 0

    frame = store.alerts(limit=5)
    assert len(frame) <= 5
    assert "severity_score" in frame.columns

    host = str(store.alerts(limit=1).iloc[0]["src_ip"]).split(";")[0]
    assert not store.alerts(host=host).empty

    events = store.events(limit=10)
    assert len(events) <= 10


def test_verdict_roundtrip(store):
    store.record_verdict("fp-test", "false_positive", alert_id="ALT-0001",
                         domain="bad.example.com", detector="dga", note="test")
    verdicts = store.verdicts()
    assert len(verdicts) == 1
    assert verdicts.iloc[0]["verdict"] == "false_positive"


def test_store_hosts(store):
    hosts = store.hosts(limit=10)
    assert not hosts.empty
    assert "src_ip" in hosts.columns
    assert hosts["n_alerts"].iloc[0] >= 1


def test_store_preserves_answer_lists(store):
    events = store.events(limit=200)
    values = [v for v in events["response_ips"] if v is not None]
    assert values
    assert any(
        not isinstance(v, str) and hasattr(v, "__len__")
        for v in values
    )


def test_filters_and_query(store):
    frame = store.alerts(limit=5)
    row = frame.iloc[0]
    assert not store.alerts(severity=row["severity_label"]).empty
    assert not store.alerts(detector=row["detector"]).empty
    assert not store.alerts(domain=row["registrable_domain"]).empty

    since = pd.Timestamp(row["timestamp"])
    until = since + pd.Timedelta(days=1)
    assert not store.alerts(since=since, until=until).empty
    assert store.query("SELECT ? AS x", [7]).iloc[0]["x"] == 7


def test_empty_store_and_writes(tmp_path):
    empty = Store(tmp_path / "empty")
    assert not empty.has_data
    assert empty.summary()["events"] == 0
    assert empty.alerts().empty
    assert empty.events().empty
    assert empty.verdicts().empty

    assert empty.write_events(pd.DataFrame()) == 0
    assert empty.write_alerts(pd.DataFrame()) == 0
    assert empty.alerts_path.exists()


def test_reset_and_invalid_verdict(store):
    with pytest.raises(ValueError):
        store.record_verdict("fp", "not-a-verdict")
    store.reset()
    assert not store.has_data
