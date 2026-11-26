import pytest

from config import AppConfig, load_config


def test_defaults_are_valid():
    cfg = AppConfig()
    assert cfg.detectors.dga.enabled
    assert "google.com" in cfg.allowlists.domains
    assert "paypal.com" in cfg.allowlists.brands


def test_load_yaml_and_hash(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(
        "version: '2.1'\n"
        "detectors:\n"
        "  dga:\n"
        "    score_threshold: 55\n",
        encoding="utf-8",
    )
    cfg = load_config(path)
    assert cfg.version == "2.1"
    assert cfg.detectors.dga.score_threshold == 55
    assert cfg.hash() == cfg.hash()


def test_unknown_key_fails_fast(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(
        "detectors:\n  dga:\n    not_a_real_setting: 1\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Invalid configuration"):
        load_config(path)


def test_brands_are_implicitly_allowlisted():
    cfg = AppConfig()
    for brand in cfg.allowlists.brands:
        assert brand in cfg.allowlists.domains
