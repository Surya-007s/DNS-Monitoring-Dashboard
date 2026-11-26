import pandas as pd
import pytest

from streaming import (
    FileFollower, KafkaSource, ReplaySource, WindowedStream, replay_file,
)


def _beacon_events(events_factory, start="2026-01-01T00:00:00", n=20):
    base = pd.Timestamp(start)
    return events_factory([
        {
            "timestamp": base + pd.Timedelta(seconds=60 * i),
            "query_name": "beacon.example.com",
            "response_code": "NOERROR",
        }
        for i in range(n)
    ])


def test_windowed_stream_emits_each_alert_once(events_factory, cfg):
    stream = WindowedStream(window_minutes=60, config=cfg)
    stream.feed(_beacon_events(events_factory))
    first = stream.detect()
    assert not first.empty
    assert stream.stats.alerts_emitted == len(first)

    second = stream.detect()
    assert second.empty  # same fingerprints are not re-emitted
    assert stream.stats.events_seen == 20


def test_window_bounds_memory(events_factory, cfg):
    stream = WindowedStream(window_minutes=10, config=cfg)
    stream.feed(_beacon_events(events_factory, "2026-01-01T00:00:00", 20))
    stream.feed(_beacon_events(events_factory, "2026-01-01T04:00:00", 5))
    # Only the newest 10-minute window remains buffered.
    assert stream.buffer_size <= 5


def test_replay_file_returns_alerts(cfg, tmp_path, events_factory):
    path = tmp_path / "dns.csv"
    _beacon_events(events_factory).to_csv(path, index=False)
    alerts, stats = replay_file(path, fmt="csv", window_minutes=60, config=cfg)
    assert stats.events_seen == 20
    assert not alerts.empty
    assert set(alerts["detector"]) >= {"beaconing"}


def test_streaming_and_batch_agree(cfg, tmp_path, events_factory):
    """Week 9 deliverable: same data in, same alert fingerprints out."""
    from detectors import run_all_detectors
    from log_parser import load_log

    base = pd.Timestamp("2026-01-01T00:00:00")
    rows = []
    for i in range(20):
        rows.append({
            "timestamp": base + pd.Timedelta(seconds=60 * i),
            "query_name": "beacon.example.com",
            "response_code": "NOERROR",
        })
    for i in range(25):
        rows.append({
            "timestamp": base + pd.Timedelta(seconds=90 * i),
            "query_name": f"x{i}8f3kd92mz1q.com",
            "response_code": "NXDOMAIN",
        })
    path = tmp_path / "mixed.csv"
    events_factory(rows).to_csv(path, index=False)

    batch = run_all_detectors(load_log(path, fmt="csv", config=cfg), config=cfg)
    streamed, _ = replay_file(path, fmt="csv", window_minutes=600,
                              chunk_size=7, config=cfg)

    def identity(frame):
        return set(zip(frame["detector"], frame["src_ip"], frame["domain"]))

    # A streaming beacon is emitted as soon as it crosses the minimum query
    # count, so its evidence/score is smaller than the batch alert.  Parity is
    # therefore at the entity level; per-domain alerts must match exactly.
    assert identity(streamed) == identity(batch)
    dga_batch = set(batch.loc[batch["detector"] == "dga", "fingerprint"])
    dga_stream = set(streamed.loc[streamed["detector"] == "dga", "fingerprint"])
    assert dga_stream == dga_batch


def test_file_follower_reads_and_times_out(tmp_path):
    path = tmp_path / "grow.log"
    path.write_text("line one\nline two\n", encoding="utf-8")
    follower = FileFollower(path, poll_interval=0.01)
    try:
        assert follower.readline(timeout=0.1) == "line one"
        assert follower.readline(timeout=0.1) == "line two"
        assert follower.readline(timeout=0.01) is None
    finally:
        follower.close()


def test_replay_source_yields_lines(tmp_path):
    path = tmp_path / "replay.log"
    path.write_text("a\nb\n", encoding="utf-8")
    assert list(ReplaySource(path)) == ["a", "b"]


def test_empty_window_is_safe(cfg):
    stream = WindowedStream(window_minutes=60, config=cfg)
    stream.feed(pd.DataFrame())
    assert stream.buffer_size == 0
    assert stream.detect().empty
    assert stream.flush().empty
    assert stream.stats.events_seen == 0


def test_kafka_source_is_optional():
    try:
        import confluent_kafka  # noqa: F401
    except ImportError:
        with pytest.raises(RuntimeError):
            KafkaSource("dns")
