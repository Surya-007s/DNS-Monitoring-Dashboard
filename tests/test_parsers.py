import gzip
from datetime import datetime, timedelta

import pandas as pd
import pytest

from common import split_domain
from log_parser import LogParseError, load_log


def _bind_log(tmp_path, n=20, start=datetime(2026, 8, 18, 10, 0, 0)):
    lines = []
    for i in range(n):
        ts = start + timedelta(seconds=60 * i)
        stamp = ts.strftime("%d-%b-%Y %H:%M:%S.%f")[:-3]
        lines.append(
            f"{stamp} queries: info: client @0x7f8a2c0 192.168.1.10#54321 "
            f"(c2.example.com): query: c2.example.com IN A + (10.0.0.1)"
        )
        err_stamp = (ts + timedelta(milliseconds=100)).strftime("%d-%b-%Y %H:%M:%S.%f")[:-3]
        lines.append(
            f"{err_stamp} query-errors: info: client @0x7f8a2c0 192.168.1.10#54321 "
            f"(c2.example.com): view internal: query failed (NXDOMAIN) for "
            f"c2.example.com/IN/A at query.c:1234"
        )
    path = tmp_path / "bind.log"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_bind_query_and_error_are_one_row(tmp_path):
    """F1: a query + its query-errors line must not become two events."""
    df = load_log(_bind_log(tmp_path), fmt="bind")
    assert len(df) == 20
    assert (df["response_code"] == "NXDOMAIN").all()


def test_bind_join_recovers_perfect_beacon(tmp_path, cfg):
    """F1 regression: 60 s beacon must have CV 0, not 1.02."""
    from detectors import detect_beaconing

    df = load_log(_bind_log(tmp_path, n=12), fmt="bind")
    alerts = detect_beaconing(df, config=cfg)
    assert not alerts.empty
    assert alerts.iloc[0]["detector"] == "beaconing"


def _zeek_log(tmp_path, n=10, ts=1700000000.0):
    header = (
        "#separator \\x09\n"
        "#set_separator\t,\n"
        "#empty_field\t(empty)\n"
        "#unset_field\t-\n"
        "#path\tdns\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\t"
        "trans_id\trtt\tquery\tqclass\tqclass_name\tqtype\tqtype_name\trcode\t"
        "rcode_name\tAA\tTC\tRD\tRA\tZ\tanswers\tTTLs\trejected\n"
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\tinterval\t"
        "string\tcount\tstring\tcount\tstring\tcount\tstring\tbool\tbool\tbool\t"
        "bool\tcount\tvector[string]\tvector[interval]\tbool\n"
    )
    lines = []
    for i in range(n):
        answers = ",".join(f"10.{i}.0.{j + 1}" for j in range(5))
        ttls = ",".join("60" for _ in range(5))
        lines.append(
            f"{ts + i}\tC1\t192.168.1.5\t50000\t8.8.8.8\t53\tudp\t1\t0.01\t"
            f"flux.example.com\t1\tC_INET\t1\tA\t0\tNOERROR\tF\tF\tT\tT\t0\t"
            f"{answers}\t{ttls}\tF"
        )
    path = tmp_path / "zeek.log"
    path.write_text(header + "\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_zeek_keeps_all_answer_ips(tmp_path):
    """F2: all answer IPs are retained, not just the first."""
    df = load_log(_zeek_log(tmp_path), fmt="zeek")
    assert len(df) == 10
    assert df.iloc[0]["answer_count"] == 5
    assert len(df.iloc[0]["response_ips"]) == 5
    assert df.iloc[0]["response_ip"] == "10.0.0.1"


def test_fast_flux_sees_all_zeek_ips(tmp_path, cfg):
    df = load_log(_zeek_log(tmp_path, n=10), fmt="zeek")
    from detectors import detect_fast_flux

    alerts = detect_fast_flux(df, config=cfg)
    assert not alerts.empty
    import json
    evidence = json.loads(alerts.iloc[0]["evidence"])
    assert evidence["distinct_ips"] == 50


def test_zeek_timestamp_is_utc(tmp_path):
    """F3: epoch seconds must be interpreted as UTC, not local time."""
    df = load_log(_zeek_log(tmp_path, n=1), fmt="zeek")
    expected = pd.Timestamp(1700000000.0, unit="s").to_pydatetime()
    assert df.iloc[0]["timestamp"].to_pydatetime() == expected


def test_zeek_json_lines(tmp_path):
    path = tmp_path / "dns.json"
    path.write_text(
        '{"ts": 1700000000.0, "id.orig_h": "192.168.1.5", "query": "example.com", '
        '"qtype_name": "A", "rcode_name": "NOERROR", "answers": ["1.2.3.4"], "TTLs": [300]}\n',
        encoding="utf-8",
    )
    df = load_log(path, fmt="zeek_json")
    assert len(df) == 1
    assert df.iloc[0]["response_ips"] == ["1.2.3.4"]


def test_gzip_input(tmp_path):
    path = tmp_path / "zeek.log.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        handle.write(_zeek_log(tmp_path).read_text(encoding="utf-8"))
    df = load_log(path)
    assert len(df) == 10


@pytest.mark.parametrize("domain,expected", [
    ("mail.gov.in", "mail.gov.in"),
    ("a.nic.in", "a.nic.in"),
    ("x.ac.in", "x.ac.in"),
    ("y.edu.in", "y.edu.in"),
    ("z.com.sg", "z.com.sg"),
    ("q.co.kr", "q.co.kr"),
    ("w.com.pk", "w.com.pk"),
    ("vpn.example.co.uk", "example.co.uk"),
    ("www.google.com", "google.com"),
])
def test_multi_part_tlds(domain, expected):
    """F4: gov.in / nic.in / ac.in / edu.in / com.sg / co.kr / com.pk."""
    assert split_domain(domain)[1] == expected


def test_malformed_rows_dropped_or_rejected(tmp_path):
    path = tmp_path / "bad.csv"
    path.write_text(
        "timestamp,src_ip,query_name,query_type,response_code,response_ip,ttl\n"
        "2026-01-01T00:00:00,10.0.0.1,ok.example.com,A,NOERROR,1.2.3.4,300\n"
        "2026-01-01T00:01:00,10.0.0.1,,A,NOERROR,1.2.3.4,300\n",
        encoding="utf-8",
    )
    df = load_log(path, fmt="csv")
    assert len(df) == 1
    assert "invalid row" in " ".join(df.attrs.get("parse_warnings", []))

    with pytest.raises(LogParseError):
        load_log(path, fmt="csv", strict=True)
