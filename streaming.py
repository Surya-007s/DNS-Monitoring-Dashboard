"""
streaming.py
============
Streaming ingestion and replay (FR-07, week 9).

The batch pipeline is the reference implementation.  Streaming is a
single-process, bounded-state adapter:

  * ``FileFollower`` tails a growing/rotated Zeek or BIND log.
  * ``ReplaySource`` replays a recorded log at a configurable speed for demos.
  * ``WindowedStream`` keeps a rolling time window, re-runs the existing
    detectors on that window and emits only new alert fingerprints.

The window is the bound: memory and detection cost are proportional to the
traffic inside ``window_minutes``, not to total file size.  A true
incremental implementation (per-entity counters) is the next optimisation;
the public interface is designed so it can replace ``WindowedStream`` without
changing the dashboard/API.

Kafka is intentionally optional: ``KafkaSource`` is a thin placeholder that
raises a clear error unless ``confluent-kafka`` is installed.  Small
deployments should use the file follower.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd

from detectors import run_all_detectors


def _cfg(config):
    if config is not None:
        return config
    from config import get_config
    return get_config()


class FileFollower:
    """Tail a text file, surviving truncation and rotation."""

    def __init__(self, path: str | os.PathLike, poll_interval: float = 1.0,
                 from_beginning: bool = True):
        self.path = Path(path)
        self.poll_interval = poll_interval
        self.position = 0
        self._identity = None
        self._handle = None
        if not from_beginning and self.path.exists():
            self.position = self.path.stat().st_size
        self._open()

    def _identity_of(self, stat) -> tuple:
        # st_ino is unreliable on Windows; size+mtime detects replacement.
        return (getattr(stat, "st_ino", 0), stat.st_size, stat.st_mtime_ns)

    def _open(self):
        if self._handle:
            self._handle.close()
        self._handle = self.path.open("r", encoding="utf-8", errors="replace")
        self._handle.seek(self.position)
        try:
            self._identity = self._identity_of(self.path.stat())
        except OSError:
            self._identity = None

    def _maybe_rotate(self):
        try:
            stat = self.path.stat()
        except OSError:
            return
        if stat.st_size < self.position:
            # Truncated: restart from the beginning.
            self.position = 0
            self._open()
            return
        if self._identity and getattr(stat, "st_ino", 0) != self._identity[0] and getattr(stat, "st_ino", 0):
            self.position = 0
            self._open()

    def readline(self, timeout: float | None = None) -> str | None:
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            self._maybe_rotate()
            line = self._handle.readline()
            if line:
                self.position = self._handle.tell()
                return line.rstrip("\n")
            if deadline is not None and time.monotonic() >= deadline:
                return None
            time.sleep(self.poll_interval)

    def __iter__(self):
        while True:
            line = self.readline()
            if line is not None:
                yield line

    def close(self):
        if self._handle:
            self._handle.close()
            self._handle = None


class ReplaySource:
    """Yield lines from a recorded file, optionally throttled."""

    def __init__(self, path: str | os.PathLike, speed: float = 0.0,
                 poll_interval: float = 0.0):
        self.path = Path(path)
        self.speed = max(float(speed), 0.0)
        self.poll_interval = poll_interval

    def __iter__(self):
        with self.path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if self.speed:
                    time.sleep(1.0 / self.speed)
                elif self.poll_interval:
                    time.sleep(self.poll_interval)
                yield line.rstrip("\n")


class KafkaSource:
    """Optional adapter placeholder; install confluent-kafka to use it."""

    def __init__(self, topic: str, bootstrap_servers: str = "localhost:9092", **kwargs):
        try:
            from confluent_kafka import Consumer  # noqa: F401
        except Exception as exc:
            raise RuntimeError(
                "Kafka support requires confluent-kafka; install it or use FileFollower"
            ) from exc
        self.topic = topic
        self.bootstrap_servers = bootstrap_servers
        self.kwargs = kwargs

    def __iter__(self):
        raise NotImplementedError("KafkaSource is an adapter stub; wire a Consumer here")


@dataclass
class StreamStats:
    events_seen: int = 0
    alerts_emitted: int = 0
    batches: int = 0
    last_event_ts: pd.Timestamp | None = None
    last_batch_at: float | None = None
    lag_seconds: float = 0.0


@dataclass
class WindowedStream:
    """Rolling-window streaming detector with bounded memory."""

    window_minutes: float = 60.0
    config: object = None
    stats: StreamStats = field(default_factory=StreamStats)
    _buffer: pd.DataFrame = field(default_factory=pd.DataFrame)
    _seen: set[str] = field(default_factory=set)

    def __post_init__(self):
        self.config = _cfg(self.config)

    def feed(self, events: pd.DataFrame):
        if events is None or events.empty:
            return
        self._buffer = (
            pd.concat([self._buffer, events], ignore_index=True)
            if not self._buffer.empty else events.copy()
        )
        self._buffer = self._buffer.sort_values("timestamp").reset_index(drop=True)
        self.stats.events_seen += len(events)
        self.stats.batches += 1
        self.stats.last_batch_at = time.time()
        last = self._buffer["timestamp"].max()
        self.stats.last_event_ts = last
        if self.window_minutes and self.window_minutes > 0:
            cutoff = last - pd.Timedelta(minutes=self.window_minutes)
            self._buffer = self._buffer[self._buffer["timestamp"] >= cutoff].reset_index(drop=True)
        self.stats.lag_seconds = max(0.0, time.time() - (last.timestamp() if hasattr(last, "timestamp") else time.time()))

    def detect(self) -> pd.DataFrame:
        if self._buffer.empty:
            return pd.DataFrame()
        alerts = run_all_detectors(
            self._buffer, config=self.config, apply_dedupe=True
        )
        if alerts.empty:
            return alerts
        # Dedupe on the stable entity identity, not the fingerprint: a beacon's
        # evidence (and therefore its score/timestamp-derived fingerprint) grows
        # with every new query, but it is still the same active alert.  Batch
        # mode dedupes within a time window; streaming keeps the entity until
        # the process restarts.
        identities = (
            alerts["detector"].astype(str) + "|"
            + alerts["src_ip"].astype(str) + "|"
            + alerts["domain"].astype(str)
        )
        fresh_mask = ~identities.isin(self._seen)
        fresh = alerts[fresh_mask].copy()
        self._seen.update(identities[fresh_mask])
        self.stats.alerts_emitted += len(fresh)
        return fresh

    def flush(self) -> pd.DataFrame:
        return self.detect()

    @property
    def buffer_size(self) -> int:
        return len(self._buffer)


def replay_file(path: str | os.PathLike, fmt: str = "auto", speed: float = 0.0,
                window_minutes: float = 60.0, chunk_size: int = 20_000,
                on_alerts=None, config=None):
    """Replay a recorded log through the streaming engine.

    Returns (alerts, stats).  ``on_alerts`` is called with each new batch of
    alerts, which is how the dashboard/CLI can print or publish them live.
    """
    from log_parser import iter_log_chunks

    stream = WindowedStream(window_minutes=window_minutes, config=config)
    emitted = []
    for chunk in iter_log_chunks(path, fmt=fmt, chunksize=chunk_size, config=config):
        stream.feed(chunk)
        new = stream.detect()
        if not new.empty:
            emitted.append(new)
            if on_alerts:
                on_alerts(new)
        if speed:
            time.sleep(1.0 / max(speed, 0.001))
    if not emitted:
        return pd.DataFrame(), stream.stats
    return pd.concat(emitted, ignore_index=True), stream.stats


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default="sample_logs/zeek_sample.log")
    parser.add_argument("--format", default="auto")
    parser.add_argument("--speed", type=float, default=0.0,
                        help="batches per second (0 = as fast as possible)")
    parser.add_argument("--window", type=float, default=60.0)
    args = parser.parse_args()

    def _print(batch):
        print(batch[["alert_id", "severity_label", "detector", "src_ip", "domain"]].to_string(index=False))

    alerts, stats = replay_file(args.input, fmt=args.format, speed=args.speed,
                                window_minutes=args.window, on_alerts=_print)
    print(f"\nStream finished: {stats.events_seen} events, "
          f"{stats.alerts_emitted} alerts, {stats.batches} batches")


if __name__ == "__main__":
    main()
