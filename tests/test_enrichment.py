import pandas as pd

from enrichment import (
    RDAPEnricher, _parse_rdap, enrich_dataframe, load_intel_files,
)


def test_load_intel_files_handles_csv_and_comments(tmp_path):
    path = tmp_path / "intel.csv"
    path.write_text(
        "# abuse.ch export\n"
        "https://bad.example.com/payload,online\n"
        "evil.example.net,online\n"
        "10.0.0.9,online\n",
        encoding="utf-8",
    )
    indicators = load_intel_files([str(path), str(tmp_path / "missing.txt")])
    assert "bad.example.com" in indicators
    assert "evil.example.net" in indicators
    assert "10.0.0.9" in indicators


def test_parse_rdap_age_and_registrar():
    payload = {
        "events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}],
        "entities": [
            {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]]},
        ],
    }
    parsed = _parse_rdap(payload)
    assert parsed["age_days"] > 1000
    assert parsed["registrar"] == "Example Registrar"


def test_offline_enrichment_makes_no_lookup_and_preserves_ages(events_factory):
    df = events_factory([
        {"query_name": "example.com", "domain_age_days": 400.0},
        {"query_name": "other.example.net"},
    ])
    out = enrich_dataframe(df, offline=True)
    assert out.iloc[0]["domain_age_days"] == 400.0
    assert bool(out["intel_match"].any()) is False
    assert set(out["enrichment_status"]) == {"unknown"}


def test_intel_match_is_attached(events_factory, cfg, tmp_path):
    intel = tmp_path / "intel.txt"
    intel.write_text("evil.example.net\n", encoding="utf-8")
    local = cfg.model_copy(deep=True)
    local.enrichment.intel_files = [str(intel)]
    local.enrichment.cache_path = str(tmp_path / "rdap.sqlite")

    df = events_factory([
        {"query_name": "evil.example.net"},
        {"query_name": "good.example.com"},
    ])
    out = enrich_dataframe(df, config=local, offline=True)
    matches = out.set_index("registrable_domain")["intel_match"]
    assert bool(matches["example.net"]) is True
    assert bool(matches["example.com"]) is False


def test_rdap_offline_and_missing_fields(events_factory, cfg, tmp_path):
    local = cfg.model_copy(deep=True)
    local.enrichment.cache_path = str(tmp_path / "rdap.sqlite")
    enricher = RDAPEnricher(local)
    assert enricher.lookup("example.com", offline=True) is None
    assert _parse_rdap({})["age_days"] is None
    assert _parse_rdap({})["registrar"] is None
