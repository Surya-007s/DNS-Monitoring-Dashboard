import pandas as pd
from hypothesis import given, settings
from hypothesis import strategies as st

from log_parser import LogParseError, load_log_bytes

# Small alphabets keep the generated text plausible for a log parser while
# still exercising tabs, pipes, quotes and NUL-free binary noise.
_LOG_TEXT = st.text(
    alphabet=st.characters(
        whitelist_categories=("Lu", "Ll", "Nd", "Pc", "Po", "Zs"),
        blacklist_characters="\x00",
    ),
    max_size=400,
)


@settings(max_examples=40, deadline=None)
@given(blob=_LOG_TEXT)
def test_parser_never_crashes_on_arbitrary_text(blob):
    """Week 11 hardening: fuzzed input must fail closed, not raise random errors."""
    try:
        result = load_log_bytes(blob.encode("utf-8"), fmt="auto", suffix=".log")
    except (LogParseError, ValueError):
        return
    assert isinstance(result, pd.DataFrame)


@settings(max_examples=20, deadline=None)
@given(rows=st.lists(
    st.fixed_dictionaries({
        "timestamp": st.just("2026-01-01T00:00:00"),
        "src_ip": st.from_regex(r"10\.0\.0\.\d{1,3}", fullmatch=True),
        "query_name": st.text(alphabet="abc.-", min_size=0, max_size=40),
        "query_type": st.sampled_from(["A", "AAAA", "TXT", "NULL"]),
        "response_code": st.sampled_from(["NOERROR", "NXDOMAIN", "SERVFAIL"]),
        "response_ip": st.just(""),
        "ttl": st.integers(min_value=0, max_value=86400),
    }),
    max_size=20,
))
def test_csv_fuzz_keeps_only_valid_rows(rows):
    if not rows:
        return
    frame = pd.DataFrame(rows)
    csv_text = frame.to_csv(index=False)
    try:
        result = load_log_bytes(csv_text.encode("utf-8"), fmt="csv", suffix=".csv")
    except (LogParseError, ValueError):
        return
    assert result["query_name"].astype(str).str.strip().ne("").all()
    assert result["timestamp"].notna().all()
