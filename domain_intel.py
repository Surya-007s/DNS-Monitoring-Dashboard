"""
domain_intel.py
===============
Pure data-shaping helpers for the Domain Detail page.

Everything here works on the existing ``raw_df`` (parsed DNS events) and
``alerts_df`` (detector output) and returns plain Python/pandas objects, so it
can be unit-tested without Streamlit and reused by the API.  No network calls,
no fabricated values: when an input is empty the helpers return empty/zero
results and the UI renders an explicit "unavailable" state.
"""

from __future__ import annotations

import pandas as pd

from common import DETECTOR_META, SEVERITY_ORDER, registrable_domain, split_domain

QUERY_NAME_COL = "query_name"
SEVERITY_RANK = SEVERITY_ORDER  # Critical=0 ... Low=3


# ---------------------------------------------------------------------------
# Matching / selection
# ---------------------------------------------------------------------------

def alert_matches_domain(row: pd.Series, selected: str) -> bool:
    """Match a selected registrable domain against every stored query name.

    Kept behaviour-compatible with the dashboard's historical matcher so a
    beacon alert stored under ``beacon.c2.example.com`` is still found when the
    user selects ``example.com``.
    """
    candidates = set()
    for part in str(row.get("domain", "")).split(";"):
        part = part.strip()
        if part:
            candidates.add(part)
            candidates.add(split_domain(part)[1] or part)
    if row.get("registrable_domain"):
        candidates.add(str(row["registrable_domain"]))
    return selected in candidates


def domain_rows(raw_df: pd.DataFrame, domain: str) -> pd.DataFrame:
    if raw_df is None or raw_df.empty or "registrable_domain" not in raw_df.columns:
        return pd.DataFrame() if raw_df is None else raw_df.iloc[0:0]
    return raw_df[raw_df["registrable_domain"] == domain]


def domain_alerts(alerts_df: pd.DataFrame, domain: str) -> pd.DataFrame:
    if alerts_df is None or alerts_df.empty:
        return pd.DataFrame() if alerts_df is None else alerts_df.iloc[0:0]
    mask = alerts_df.apply(lambda row: alert_matches_domain(row, domain), axis=1)
    return alerts_df[mask]


# ---------------------------------------------------------------------------
# Summary statistics
# ---------------------------------------------------------------------------

def _max_severity(labels) -> str:
    labels = [str(x) for x in labels if str(x)]
    if not labels:
        return ""
    return sorted(labels, key=lambda s: SEVERITY_RANK.get(s, 9))[0]


def _domain_risk(alerts: pd.DataFrame) -> float:
    if alerts is None or alerts.empty:
        return 0.0
    try:
        from risk import compute_host_risk
        host_risk = compute_host_risk(alerts)
    except Exception:
        return 0.0
    if host_risk is None or host_risk.empty:
        return 0.0
    return float(host_risk["risk_score"].max())


def domain_stats(raw_df: pd.DataFrame, alerts_df: pd.DataFrame,
                 domain: str) -> dict:
    grp = domain_rows(raw_df, domain)
    alerts = domain_alerts(alerts_df, domain)

    total = int(len(grp))
    nx_rate = 0.0
    if total and "response_code" in grp.columns:
        nx_rate = float((grp["response_code"] == "NXDOMAIN").mean() * 100)

    return {
        "domain": domain,
        "total_queries": total,
        "hosts": int(grp["src_ip"].nunique()) if total and "src_ip" in grp else 0,
        "first_seen": grp["timestamp"].min() if total and "timestamp" in grp else None,
        "last_seen": grp["timestamp"].max() if total and "timestamp" in grp else None,
        "nxdomain_rate": nx_rate,
        "alerts": int(len(alerts)),
        "detectors": sorted(set(alerts["detector"])) if not alerts.empty else [],
        "max_severity": _max_severity(alerts["severity_label"]) if not alerts.empty else "",
        "risk_score": _domain_risk(alerts),
        "response_ips": (
            int(grp["response_ip"].replace("", pd.NA).dropna().nunique())
            if total and "response_ip" in grp else 0
        ),
    }


# ---------------------------------------------------------------------------
# Query analysis
# ---------------------------------------------------------------------------

def query_breakdown(raw_df: pd.DataFrame, domain: str) -> dict:
    grp = domain_rows(raw_df, domain)
    if grp.empty:
        return {
            "record_types": pd.Series(dtype="int64"),
            "responses": pd.Series(dtype="int64"),
            "source_ips": pd.Series(dtype="int64"),
            "query_names": pd.Series(dtype="int64"),
            "response_ips": pd.Series(dtype="int64"),
        }

    def _counts(column: str) -> pd.Series:
        if column not in grp.columns:
            return pd.Series(dtype="int64")
        values = grp[column].astype(str).str.strip()
        values = values[values != ""]
        return values.value_counts()

    names = _counts(QUERY_NAME_COL) if QUERY_NAME_COL in grp.columns else pd.Series(dtype="int64")
    return {
        "record_types": _counts("query_type"),
        "responses": _counts("response_code"),
        "source_ips": _counts("src_ip"),
        "query_names": names,
        "response_ips": _counts("response_ip"),
    }


def top_subdomains(raw_df: pd.DataFrame, domain: str, limit: int = 10) -> pd.DataFrame:
    """Most-queried fully-qualified names for the domain (real observations)."""
    grp = domain_rows(raw_df, domain)
    if grp.empty or QUERY_NAME_COL not in grp.columns:
        return pd.DataFrame(columns=["query_name", "queries", "hosts"])
    frame = grp.copy()
    frame["query_name"] = frame["query_name"].astype(str).str.strip()
    frame = frame[frame["query_name"] != ""]
    if frame.empty:
        return pd.DataFrame(columns=["query_name", "queries", "hosts"])
    agg = (
        frame.groupby("query_name", observed=True)
        .agg(queries=("query_name", "size"),
             hosts=("src_ip", "nunique"))
        .sort_values("queries", ascending=False)
        .head(limit)
        .reset_index()
    )
    return agg


def response_ip_summary(raw_df: pd.DataFrame, domain: str,
                        limit: int = 10) -> pd.DataFrame:
    grp = domain_rows(raw_df, domain)
    if grp.empty or "response_ip" not in grp.columns:
        return pd.DataFrame(columns=["response_ip", "queries", "hosts",
                                     "first_seen", "last_seen"])
    frame = grp.copy()
    frame["response_ip"] = frame["response_ip"].astype(str).str.strip()
    frame = frame[(frame["response_ip"] != "") & (frame["response_ip"] != "nan")]
    if frame.empty:
        return pd.DataFrame(columns=["response_ip", "queries", "hosts",
                                     "first_seen", "last_seen"])
    agg = (
        frame.groupby("response_ip", observed=True)
        .agg(queries=("response_ip", "size"),
             hosts=("src_ip", "nunique"),
             first_seen=("timestamp", "min"),
             last_seen=("timestamp", "max"))
        .sort_values("queries", ascending=False)
        .head(limit)
        .reset_index()
    )
    return agg


# ---------------------------------------------------------------------------
# Related hosts
# ---------------------------------------------------------------------------

def domain_hosts(raw_df: pd.DataFrame, alerts_df: pd.DataFrame,
                 domain: str) -> pd.DataFrame:
    """One row per source host observed querying the domain.

    ``risk_score`` comes from the existing ``risk.compute_host_risk``; hosts
    with no alerts simply score 0.
    """
    columns = ["src_ip", "queries", "first_seen", "last_seen", "n_alerts",
               "max_severity", "risk_score", "detectors"]
    grp = domain_rows(raw_df, domain)
    if grp.empty or "src_ip" not in grp.columns:
        return pd.DataFrame(columns=columns)

    hosts = (
        grp.groupby("src_ip", observed=True)
        .agg(queries=("src_ip", "size"),
             first_seen=("timestamp", "min"),
             last_seen=("timestamp", "max"))
        .reset_index()
    )

    alerts = domain_alerts(alerts_df, domain)
    if alerts.empty:
        hosts["n_alerts"] = 0
        hosts["max_severity"] = ""
        hosts["detectors"] = ""
        hosts["risk_score"] = 0.0
        return hosts[columns]

    exploded = alerts.assign(src_ip=alerts["src_ip"].astype(str).str.split(";")).explode("src_ip")
    exploded["src_ip"] = exploded["src_ip"].astype(str).str.strip()
    exploded = exploded[exploded["src_ip"] != ""]

    per_host = (
        exploded.groupby("src_ip", observed=True)
        .agg(n_alerts=("alert_id", "size"),
             detectors=("detector", lambda s: ", ".join(sorted(set(s)))))
        .reset_index()
    )
    severity = (
        exploded.assign(_rank=exploded["severity_label"].map(SEVERITY_RANK).fillna(9))
        .groupby("src_ip", observed=True)["severity_label"]
        .agg(lambda s: _max_severity(s))
        .reset_index()
        .rename(columns={"severity_label": "max_severity"})
    )

    try:
        from risk import compute_host_risk
        risk = compute_host_risk(alerts)[["src_ip", "risk_score"]]
    except Exception:
        risk = pd.DataFrame(columns=["src_ip", "risk_score"])

    merged = (
        hosts.merge(per_host, on="src_ip", how="left")
        .merge(severity, on="src_ip", how="left")
        .merge(risk, on="src_ip", how="left")
    )
    merged["n_alerts"] = merged["n_alerts"].fillna(0).astype(int)
    merged["detectors"] = merged["detectors"].fillna("")
    merged["max_severity"] = merged["max_severity"].fillna("")
    merged["risk_score"] = merged["risk_score"].fillna(0.0)
    return merged.sort_values(["risk_score", "n_alerts", "queries"],
                              ascending=False)[columns]


# ---------------------------------------------------------------------------
# Related domains (shared infrastructure observed in the same log)
# ---------------------------------------------------------------------------

def related_domains(raw_df: pd.DataFrame, domain: str, limit: int = 10) -> pd.DataFrame:
    """Domains that resolved to an IP also seen for the selected domain.

    This is correlation on observed data only; it is not a claim that the
    domains are related by ownership.
    """
    columns = ["registrable_domain", "shared_ips", "queries"]
    grp = domain_rows(raw_df, domain)
    if grp.empty or "response_ip" not in raw_df.columns:
        return pd.DataFrame(columns=columns)

    ips = {
        str(v).strip() for v in grp["response_ip"].dropna().tolist()
        if str(v).strip() and str(v).strip() != "nan"
    }
    if not ips:
        return pd.DataFrame(columns=columns)

    frame = raw_df.copy()
    frame["response_ip"] = frame["response_ip"].astype(str).str.strip()
    frame = frame[frame["response_ip"].isin(ips)]
    frame = frame[frame["registrable_domain"] != domain]
    if frame.empty:
        return pd.DataFrame(columns=columns)

    agg = (
        frame.groupby("registrable_domain", observed=True)
        .agg(shared_ips=("response_ip", "nunique"),
             queries=("response_ip", "size"))
        .sort_values(["shared_ips", "queries"], ascending=False)
        .head(limit)
        .reset_index()
    )
    return agg


# ---------------------------------------------------------------------------
# Assessment banner
# ---------------------------------------------------------------------------

def build_assessment(stats: dict, vt: dict | None = None) -> dict:
    """Compose a human-readable verdict from real detector/risk/VT inputs.

    Severity is driven by detector output first.  VirusTotal can only escalate
    the banner when it is connected and actually reports something; a missing or
    unavailable VT result never changes the verdict.
    """
    alerts = stats.get("alerts", 0)
    detectors = stats.get("detectors", []) or []
    max_sev = stats.get("max_severity", "") or ""
    risk = float(stats.get("risk_score", 0.0) or 0.0)

    labels = [DETECTOR_META.get(d, {}).get("label", d.replace("_", " ").title())
              for d in detectors]
    detector_text = ", ".join(labels) if labels else "no detector findings"

    vt_note = ""
    vt_escalates = False
    if vt and vt.get("status") == "ok":
        if vt.get("verdict") == "malicious":
            vt_escalates = True
            vt_note = (f" VirusTotal flags it as malicious "
                       f"({vt.get('ratio', '?')} engines).")
        elif vt.get("verdict") == "suspicious":
            vt_note = (f" VirusTotal reports suspicious activity "
                       f"({vt.get('ratio', '?')} engines).")

    if max_sev == "Critical" or vt_escalates:
        level = "critical"
        headline = "High-risk domain – immediate investigation recommended"
    elif max_sev == "High":
        level = "high"
        headline = "Suspicious domain – review detector evidence"
    elif max_sev == "Medium":
        level = "medium"
        headline = "Anomalous domain – monitor and corroborate"
    elif alerts:
        level = "low"
        headline = "Low-confidence finding – informational"
    else:
        level = "clean"
        headline = "No detector findings for this domain"

    if alerts:
        body = (
            f"{alerts} alert(s) from {len(detectors)} detector(s): {detector_text}. "
            f"Peak severity {max_sev or 'n/a'}, host risk score {risk:.0f}/100 "
            f"across {stats.get('total_queries', 0):,} observed queries from "
            f"{stats.get('hosts', 0)} host(s)."
        )
    else:
        body = (
            f"{stats.get('total_queries', 0):,} queries from "
            f"{stats.get('hosts', 0)} host(s) with no detector findings. "
            f"Absence of alerts is not proof of safety."
        )

    return {
        "level": level,
        "headline": headline,
        "body": body + vt_note,
        "risk_score": risk,
        "detectors": detectors,
    }
