import pandas as pd
import pytest

from dashboard import UploadTooLarge, _alert_matches_domain, check_upload_size


def test_domain_detail_matches_subdomain_alerts():
    """F7: a beacon alert stores the full query name; selecting the
    registrable domain must still find it."""
    row = pd.Series({
        "domain": "beacon.c2.example.com",
        "registrable_domain": "example.com",
    })
    assert _alert_matches_domain(row, "example.com")
    assert _alert_matches_domain(row, "beacon.c2.example.com")
    assert not _alert_matches_domain(row, "other.com")


def test_domain_detail_handles_multi_domain_alerts():
    row = pd.Series({
        "domain": "a.example.com;b.example.net",
        "registrable_domain": "example.com",
    })
    assert _alert_matches_domain(row, "example.net")
    assert _alert_matches_domain(row, "example.com")


def test_upload_limit_is_enforced(cfg):
    """F10: oversized uploads are rejected before parsing."""
    allowed = b"x" * (cfg.app.max_upload_mb * 1024 * 1024)
    check_upload_size(allowed, cfg)
    with pytest.raises(UploadTooLarge):
        check_upload_size(allowed + b"x", cfg)
