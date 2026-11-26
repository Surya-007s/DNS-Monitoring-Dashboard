import os
import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import load_config  # noqa: E402
from log_parser import _finalize  # noqa: E402


@pytest.fixture(scope="session")
def cfg():
    return load_config(ROOT / "config.yaml")


@pytest.fixture(scope="session")
def synthetic(cfg):
    from log_parser import load_log
    return load_log(ROOT / "data" / "dns_log_synthetic.csv", config=cfg)


@pytest.fixture(scope="session")
def alerts(synthetic, cfg):
    from detectors import run_all_detectors
    return run_all_detectors(synthetic, config=cfg)


def make_events(rows) -> pd.DataFrame:
    """Build a normalised event frame from dicts, with defaults."""
    base = {
        "timestamp": pd.Timestamp("2026-01-01T00:00:00"),
        "src_ip": "10.0.0.1",
        "query_name": "example.com",
        "query_type": "A",
        "response_code": "NOERROR",
        "response_ip": "",
        "response_ips": [],
        "answer_ttls": [],
        "ttl": 300,
        "query_size_bytes": 40,
        "ground_truth_label": None,
    }
    out = []
    for row in rows:
        item = dict(base)
        item.update(row)
        out.append(item)
    return _finalize(pd.DataFrame(out))


@pytest.fixture
def events_factory():
    return make_events


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    monkeypatch.setenv("DNSMON_CONFIG", str(ROOT / "config.yaml"))
    monkeypatch.delenv("DNSMON_API_TOKEN", raising=False)
    monkeypatch.delenv("DNSMON_API_ALLOW_ANONYMOUS", raising=False)
    yield
