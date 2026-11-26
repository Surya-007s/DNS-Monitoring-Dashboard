"""
log_parser.py
=============
Loads DNS query logs from any of three sources and normalizes them into one
common pandas DataFrame schema that log_generator.py's output already
matches and that detectors.py is written against:

    timestamp                datetime64[ns]  (UTC, tz-naive)
    src_ip                   str
    query_name                str   (lowercased, no trailing root dot)
    query_type                 str   (upper-case, e.g. "A", "TXT", "NULL")
    response_code               str   (upper-case, "" if unknown)
    response_ip                  str   (first answer, "" if none)
    response_ips                 list  (ALL answer IPs - fixes F2)
    answer_ttls                  list  (per-answer TTLs where available)
    ttl                            Int64 (first/only TTL, 0 = unknown)
    query_size_bytes                int
    domain_age_days                 float (real/cached enrichment; NaN unknown)
    first_registered_days_ago       float (legacy simulated column)
    ground_truth_label                object (None unless synthetic data)
    registrable_domain                  str   (eTLD+1, derived)
    subdomain                            str   (labels before the
                                                  registrable domain, dot-
                                                  joined, "" if none)
    subdomain_label_count                 int
    subdomain_len                           int

Supported sources
-----------------
1. csv        - synthetic format / hand-built CSVs.
2. bind       - BIND9 ``queries`` + ``query-errors`` logs, joined so one
                query produces exactly one row (fixes F1).
3. zeek       - Zeek/Bro ``dns.log`` in TSV or JSON-lines form. All answer
                IPs and TTLs are retained, timestamps are UTC (fixes F2/F3).

Also supports gzip-compressed inputs and chunked CSV ingestion.

Usage:
    from log_parser import load_log
    df = load_log("data/dns_log_synthetic.csv")            # auto-detected
    df = load_log("sample_logs/bind_sample.log", fmt="bind")
    df = load_log("sample_logs/zeek_sample.log.gz", fmt="zeek")
"""

from __future__ import annotations

import gzip
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from common import split_domain

REQUIRED_COLUMNS = [
    "timestamp", "src_ip", "query_name", "query_type", "response_code",
    "response_ip", "ttl",
]


class LogParseError(ValueError):
    """Raised when an input cannot be normalised into the event schema."""


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def load_log(path, fmt: str = "auto", config=None, strict: bool | None = None) -> pd.DataFrame:
    """Load a DNS log file and return the normalized DataFrame described
    above. fmt: "auto" | "csv" | "bind" | "zeek" | "zeek_json"."""
    cfg = config
    if cfg is None:
        from config import get_config
        cfg = get_config()

    path = Path(path)
    if fmt == "auto":
        fmt = _detect_format(path)

    if fmt == "csv":
        df = _load_csv(path)
    elif fmt == "bind":
        df = _load_bind(path, cfg)
    elif fmt in {"zeek", "zeek_json"}:
        df = _load_zeek(path, cfg)
    else:
        raise ValueError(f"Unknown log format: {fmt!r} (expected csv/bind/zeek/auto)")

    df = _finalize(df)
    return validate_log(
        df,
        strict=cfg.ingest.strict if strict is None else strict,
        max_bad_row_ratio=cfg.ingest.max_bad_row_ratio,
    )


def load_log_bytes(data: bytes, fmt: str = "auto", suffix: str = ".log", config=None) -> pd.DataFrame:
    """Load a log already in memory (used by the Streamlit uploader).

    The temporary file is deleted immediately, fixing the F10 temp-file leak.
    """
    import os
    import tempfile

    handle, tmp_path = tempfile.mkstemp(suffix=suffix or ".log")
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(data)
        return load_log(tmp_path, fmt=fmt, config=config)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def iter_log_chunks(path, fmt: str = "auto", chunksize: int = 200_000, config=None):
    """Yield normalised chunks for large inputs.

    CSV is streamed in true chunks. BIND/Zeek are line-oriented formats that
    need a header (Zeek) or cross-line joining (BIND), so they are yielded as
    one chunk unless callers split them themselves.
    """
    cfg = config
    if cfg is None:
        from config import get_config
        cfg = get_config()

    path = Path(path)
    if fmt == "auto":
        fmt = _detect_format(path)

    if fmt != "csv":
        yield load_log(path, fmt=fmt, config=cfg)
        return

    reader = pd.read_csv(
        path, dtype=str, keep_default_na=False, na_values=[""],
        chunksize=chunksize, compression="infer",
    )
    for chunk in reader:
        if "ground_truth_label" not in chunk.columns:
            chunk["ground_truth_label"] = None
        else:
            chunk["ground_truth_label"] = chunk["ground_truth_label"].replace("", None)
        yield validate_log(_finalize(chunk), strict=cfg.ingest.strict,
                           max_bad_row_ratio=cfg.ingest.max_bad_row_ratio)


def _open_text(path: Path):
    if str(path).lower().endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("r", encoding="utf-8", errors="replace")


def _first_line(path: Path) -> str:
    with _open_text(path) as handle:
        for line in handle:
            if line.strip():
                return line.rstrip("\n")
    return ""


def _detect_format(path: Path) -> str:
    name = str(path).lower()
    if name.endswith(".csv") or name.endswith(".csv.gz"):
        return "csv"
    try:
        head = _first_line(path)
    except OSError:
        return "csv"
    if head.startswith("#separator") or head.startswith("#fields") or head.startswith("#path"):
        return "zeek"
    if head.startswith("{"):
        return "zeek_json"
    if re.match(r"^\d{2}-[A-Za-z]{3}-\d{4}\s", head):
        return "bind"
    return "csv"


# ---------------------------------------------------------------------------
# Loader: CSV
# ---------------------------------------------------------------------------

def _load_csv(path: Path) -> pd.DataFrame:
    # keep_default_na=False is NOT optional here: pandas' default NA sniffer
    # treats the literal strings "NULL" and "NA" as missing values, and
    # "NULL" is a real, meaningful DNS record type used by tunneling tools.
    df = pd.read_csv(
        path, dtype=str, keep_default_na=False, na_values=[""],
        compression="infer",
    )
    if "ground_truth_label" not in df.columns:
        df["ground_truth_label"] = None
    else:
        df["ground_truth_label"] = df["ground_truth_label"].replace("", None)
    return df


# ---------------------------------------------------------------------------
# Loader: BIND9 named query logs
# ---------------------------------------------------------------------------
# Example "queries" category line (records the incoming query only):
#   18-Aug-2026 10:15:23.456 queries: info: client @0x7f8a2c0 \
#       192.168.1.10#54321 (google.com): query: google.com IN A + (10.0.0.1)
#
# Example "query-errors" category line (records a failed *response*):
#   18-Aug-2026 10:16:01.001 query-errors: info: client @0x7f8a2c0 \
#       192.168.1.10#54321 (bad.example): view internal: query failed \
#       (NXDOMAIN) for bad.example/IN/A at query.c:1234
#
# F1 fix: the old parser emitted BOTH lines as separate events.  We now parse
# queries first, then attach each error to the nearest matching query within
# config.ingest.bind_merge_window_seconds.  One real query => one row.

_BIND_TS = r"(?P<ts>\d{2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2}:\d{2}\.\d{3})"

BIND_QUERY_RE = re.compile(
    _BIND_TS + r" queries: info: client(?: @0x[0-9a-fA-F]+)? "
    r"(?P<src_ip>[0-9a-fA-F:.]+)#\d+ \([^)]*\): query: "
    r"(?P<qname>\S+) \S+ (?P<qtype>\S+)"
)

BIND_ERROR_RE = re.compile(
    _BIND_TS + r" query-errors: info: client(?: @0x[0-9a-fA-F]+)? "
    r"(?P<src_ip>[0-9a-fA-F:.]+)#\d+ \([^)]*\): view \S+: query failed "
    r"\((?P<rcode>[A-Z]+)\) for (?P<qname>\S+)/IN/(?P<qtype>\S+)"
)


def _parse_bind_ts(raw: str) -> datetime:
    # BIND writes server-local wall-clock time.  We keep it naive (the
    # deployment's timezone is a site fact, not something a parser can infer);
    # operators can normalise with ingest.assume_utc if their servers are UTC.
    return datetime.strptime(raw, "%d-%b-%Y %H:%M:%S.%f")


def _load_bind(path: Path, cfg) -> pd.DataFrame:
    queries: list[dict] = []
    errors: list[dict] = []

    with _open_text(path) as handle:
        for line in handle:
            error = BIND_ERROR_RE.match(line)
            if error:
                errors.append({
                    "timestamp": _parse_bind_ts(error.group("ts")),
                    "src_ip": error.group("src_ip"),
                    "query_name": error.group("qname"),
                    "query_type": error.group("qtype"),
                    "response_code": error.group("rcode"),
                    "response_ip": "",
                    "ttl": 0,
                })
                continue
            query = BIND_QUERY_RE.match(line)
            if query:
                queries.append({
                    "timestamp": _parse_bind_ts(query.group("ts")),
                    "src_ip": query.group("src_ip"),
                    "query_name": query.group("qname"),
                    "query_type": query.group("qtype"),
                    "response_code": "",
                    "response_ip": "",
                    "ttl": 0,
                })
            # other lines (rndc/zone-transfer/notify/startup) are ignored

    window = float(cfg.ingest.bind_merge_window_seconds)
    by_key: dict[tuple, list[int]] = {}
    for idx, row in enumerate(queries):
        key = (
            row["src_ip"], row["query_name"].lower().rstrip("."),
            row["query_type"].upper(),
        )
        by_key.setdefault(key, []).append(idx)

    used: set[int] = set()
    unmatched: list[dict] = []
    for err in errors:
        key = (
            err["src_ip"], err["query_name"].lower().rstrip("."),
            err["query_type"].upper(),
        )
        best_idx, best_delta = None, None
        for idx in by_key.get(key, []):
            if idx in used:
                continue
            delta = abs((err["timestamp"] - queries[idx]["timestamp"]).total_seconds())
            if delta <= window and (best_delta is None or delta < best_delta):
                best_idx, best_delta = idx, delta
        if best_idx is None:
            # Error with no matching queries-category line: keep it, because
            # it is still a real event (and may be the only NXDOMAIN signal).
            unmatched.append(err)
        else:
            queries[best_idx]["response_code"] = err["response_code"]
            used.add(best_idx)

    rows = queries + unmatched
    df = pd.DataFrame(rows, columns=REQUIRED_COLUMNS)
    df["ground_truth_label"] = None
    return df


# ---------------------------------------------------------------------------
# Loader: Zeek/Bro dns.log (TSV and JSON)
# ---------------------------------------------------------------------------

def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def _decode_zeek_separator(raw: str) -> str:
    if "\\x" in raw:
        try:
            return raw.encode().decode("unicode_escape")
        except UnicodeDecodeError:
            return raw
    return raw


def _split_set(value: str, sep: str, unset: str) -> list[str]:
    if not value or value == unset:
        return []
    return [part for part in value.split(sep) if part and part != unset]


def _zeek_record_to_event(row: dict, unset: str, set_sep: str) -> dict | None:
    ts_raw = row.get("ts", unset)
    try:
        # F3: epoch seconds are UTC.  fromtimestamp() without a tz used the
        # machine's local timezone, which shifted alerts between machines.
        ts = datetime.fromtimestamp(float(ts_raw), tz=timezone.utc).replace(tzinfo=None)
    except (ValueError, TypeError, OSError):
        return None

    answers_raw = row.get("answers", unset)
    if isinstance(answers_raw, list):
        answers = [str(a) for a in answers_raw]
    else:
        answers = _split_set(str(answers_raw), set_sep, unset)
    response_ips = [ans for ans in answers if _looks_like_ip(ans)]

    ttls_raw = row.get("TTLs", unset)
    if isinstance(ttls_raw, list):
        ttl_parts = [str(t) for t in ttls_raw]
    else:
        ttl_parts = _split_set(str(ttls_raw), set_sep, unset)
    answer_ttls = []
    for part in ttl_parts:
        try:
            answer_ttls.append(int(float(part)))
        except (ValueError, TypeError):
            continue

    def _get(*names, default=""):
        for name in names:
            value = row.get(name)
            if value not in (None, unset, ""):
                return value
        return default

    rcode = str(_get("rcode_name", "rcode", default="")).upper()
    qtype = str(_get("qtype_name", "qtype", default="")).upper()
    size = _get("orig_ip_bytes", "orig_bytes", default=0)
    try:
        size = int(float(size))
    except (TypeError, ValueError):
        size = 0

    return {
        "timestamp": ts,
        "src_ip": str(_get("id.orig_h", "src_ip")),
        "query_name": str(_get("query", "query_name")),
        "query_type": qtype,
        "response_code": rcode,
        "response_ip": response_ips[0] if response_ips else "",
        "response_ips": response_ips,
        "answer_ttls": answer_ttls,
        "ttl": answer_ttls[0] if answer_ttls else 0,
        "query_size_bytes": size or pd.NA,
    }


def _load_zeek(path: Path, cfg) -> pd.DataFrame:
    fields = None
    types = None
    unset_field, set_separator = "-", ","
    events: list[dict] = []
    json_mode = False
    bad_lines = 0

    with _open_text(path) as handle:
        for line in handle:
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("{"):
                json_mode = True
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    bad_lines += 1
                    continue
                event = _zeek_record_to_event(row, "-", ",")
                if event is not None:
                    events.append(event)
                continue
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#types"):
                types = line.split("\t")[1:]
                continue
            if line.startswith("#unset_field"):
                unset_field = line.split("\t", 1)[1]
                continue
            if line.startswith("#set_separator"):
                set_separator = _decode_zeek_separator(line.split("\t", 1)[1])
                continue
            if line.startswith("#"):
                continue  # #separator, #path, #open, #close, ...
            if fields is None:
                continue  # data before a #fields header
            parts = line.split("\t")
            if len(parts) < len(fields):
                bad_lines += 1
                continue
            row = dict(zip(fields, parts[:len(fields)]))
            event = _zeek_record_to_event(row, unset_field, set_separator)
            if event is not None:
                events.append(event)

    df = pd.DataFrame(events)
    if df.empty:
        df = pd.DataFrame(columns=REQUIRED_COLUMNS + ["response_ips", "answer_ttls", "query_size_bytes"])
    df["ground_truth_label"] = None
    df.attrs["parse_warnings"] = (
        [f"{bad_lines} malformed Zeek line(s) skipped"] if bad_lines else []
    )
    if types:
        df.attrs["zeek_types"] = list(types)
    if json_mode:
        df.attrs["zeek_json"] = True
    return df


# ---------------------------------------------------------------------------
# Shared post-processing
# ---------------------------------------------------------------------------

def _empty_frame() -> pd.DataFrame:
    return pd.DataFrame(columns=[
        "timestamp", "src_ip", "query_name", "query_type", "response_code",
        "response_ip", "response_ips", "answer_ttls", "ttl", "query_size_bytes",
        "domain_age_days", "first_registered_days_ago", "ground_truth_label",
        "registrable_domain", "subdomain", "subdomain_label_count",
        "subdomain_len", "answer_count",
    ])


def _finalize(df: pd.DataFrame) -> pd.DataFrame:
    """Coerce dtypes and add the derived domain-structure columns every
    detector relies on, regardless of which loader produced the raw rows."""
    if df is None or df.empty:
        return _empty_frame()

    warnings = list(df.attrs.get("parse_warnings", []))
    df = df.copy()

    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    # Store UTC as tz-naive so comparisons and CSV round-trips are stable.
    df["timestamp"] = df["timestamp"].dt.tz_convert(None)
    before = len(df)
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp").reset_index(drop=True)
    if len(df) < before:
        warnings.append(f"{before - len(df)} row(s) without a usable timestamp dropped")

    df["src_ip"] = df.get("src_ip", "").fillna("").astype(str).str.strip()
    df["query_name"] = (
        df.get("query_name", "").fillna("").astype(str)
        .str.lower().str.rstrip(".")
    )
    df["query_type"] = df.get("query_type", "").fillna("").astype(str).str.upper()
    df["response_code"] = df.get("response_code", "").fillna("").astype(str).str.upper()
    df["response_ip"] = df.get("response_ip", "").fillna("").astype(str)

    if "response_ips" not in df.columns:
        df["response_ips"] = df["response_ip"].apply(
            lambda value: [v for v in re.split(r"[;,]", str(value)) if v]
        )
    else:
        def _as_list(value):
            if isinstance(value, list):
                return [str(v) for v in value if str(v)]
            if value is None or (isinstance(value, float) and pd.isna(value)):
                return []
            return [v for v in re.split(r"[;,]", str(value)) if v]
        df["response_ips"] = df["response_ips"].apply(_as_list)

    if "answer_ttls" not in df.columns:
        df["answer_ttls"] = [[] for _ in range(len(df))]
    else:
        df["answer_ttls"] = df["answer_ttls"].apply(
            lambda value: value if isinstance(value, list) else []
        )

    df["ttl"] = pd.to_numeric(df["ttl"], errors="coerce").fillna(0).astype("Int64")
    df["answer_count"] = df["response_ips"].apply(len)

    if "query_size_bytes" in df.columns:
        df["query_size_bytes"] = pd.to_numeric(df["query_size_bytes"], errors="coerce")
    else:
        df["query_size_bytes"] = pd.NA
    # If a source doesn't tell us the wire size, approximate it the same way
    # log_generator.py does, so detectors see a consistent feature either way.
    fallback_size = 12 + df["query_name"].str.len() + 5
    df["query_size_bytes"] = df["query_size_bytes"].fillna(fallback_size).astype(int)

    if "ground_truth_label" not in df.columns:
        df["ground_truth_label"] = None

    # Real/cached RDAP age (week 7) takes precedence over the legacy simulated
    # column, so the NRD detector works on both synthetic and enriched data.
    if "domain_age_days" in df.columns:
        df["domain_age_days"] = pd.to_numeric(df["domain_age_days"], errors="coerce")
    elif "first_registered_days_ago" in df.columns:
        df["domain_age_days"] = pd.to_numeric(
            df["first_registered_days_ago"], errors="coerce"
        )
    else:
        df["domain_age_days"] = pd.NA

    if "first_registered_days_ago" in df.columns:
        df["first_registered_days_ago"] = pd.to_numeric(
            df["first_registered_days_ago"], errors="coerce"
        )
    else:
        df["first_registered_days_ago"] = df["domain_age_days"]

    # split_domain is cached and applied to unique names only: at 1M rows the
    # same handful of names repeat heavily, and per-row PSL calls dominated
    # ingestion time in the old implementation.
    unique_names = pd.unique(df["query_name"].dropna())
    mapping = {name: split_domain(name) for name in unique_names}
    split = df["query_name"].map(mapping)
    df["subdomain"] = split.apply(lambda t: ".".join(t[0]) if t else "")
    df["registrable_domain"] = split.apply(lambda t: t[1] if t else "")
    df["subdomain_label_count"] = split.apply(lambda t: len(t[0]) if t else 0)
    df["subdomain_len"] = df["subdomain"].str.len()

    df.attrs["parse_warnings"] = warnings
    return df


def validate_log(df: pd.DataFrame, strict: bool = False, max_bad_row_ratio: float = 0.25) -> pd.DataFrame:
    """Validate the normalised schema and raise a readable error.

    ``strict=False`` tolerates a small proportion of rows with empty query
    names (they are dropped with a warning); ``strict=True`` rejects any.
    """
    missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        raise LogParseError(f"Normalised log is missing required column(s): {', '.join(missing)}")
    if df.empty:
        return df

    bad = (df["query_name"].astype(str).str.strip() == "") | (df["timestamp"].isna())
    n_bad = int(bad.sum())
    ratio = n_bad / len(df) if len(df) else 0.0

    if n_bad:
        # Tolerate a handful of malformed rows in small files (a 2-row test
        # fixture with one bad row is 50%, which is not a real parse failure),
        # but still fail on a materially broken file.
        if strict or (ratio > max_bad_row_ratio and n_bad > 10):
            raise LogParseError(
                f"{n_bad} of {len(df)} rows are invalid "
                f"(empty query_name or timestamp; ratio={ratio:.1%}). "
                "Use strict=false / raise max_bad_row_ratio only for trusted input."
            )
        df = df[~bad].copy()
        df.attrs["parse_warnings"] = list(df.attrs.get("parse_warnings", [])) + [
            f"{n_bad} invalid row(s) dropped"
        ]

    return df


# ---------------------------------------------------------------------------
# Quick manual test: `python log_parser.py <path> [fmt]`
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    test_path = sys.argv[1] if len(sys.argv) > 1 else "data/dns_log_synthetic.csv"
    test_fmt = sys.argv[2] if len(sys.argv) > 2 else "auto"
    out = load_log(test_path, fmt=test_fmt)
    print(f"Loaded {len(out)} rows from {test_path} (format={test_fmt})")
    if out.attrs.get("parse_warnings"):
        print("Warnings:", "; ".join(out.attrs["parse_warnings"]))
    print(out.head(5).to_string())
    print()
    print(out.dtypes)
