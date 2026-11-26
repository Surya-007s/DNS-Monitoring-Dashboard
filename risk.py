"""
risk.py
=======
Turns the per-event alert list from detectors.py into what a human actually
needs: which HOSTS need attention, what STORY their alerts tell, and which
alerts belong to the same incident.

Version 2 (week 8):
  * Risk is weighted by measured detector reliability and by ATT&CK tactic
    progression instead of a flat +8 per detector.
  * Alerts are grouped into per-host incidents with a timeline.
  * Analyst verdicts (true positive / false positive / suppress) can remove
    alerts and feed an allowlist on the next run.

This is deliberately separate from detectors.py: detectors answer "is this
one signal suspicious"; risk.py answers "what should a human do with it".
"""

from __future__ import annotations

import pandas as pd

from common import MITRE_TACTIC, TACTIC_ORDER, severity_label


def _cfg(config):
    if config is not None:
        return config
    from config import get_config
    return get_config()


def _tactic_for_row(row) -> str:
    tactic = row.get("tactic") if hasattr(row, "get") else None
    if tactic and str(tactic) not in ("", "nan", "None", "Other"):
        return str(tactic)
    return MITRE_TACTIC.get(str(row.get("mitre_id", "")), "Other")


def compute_host_risk(alerts_df: pd.DataFrame, config=None) -> pd.DataFrame:
    """One row per host that appears in any alert, sorted highest-risk first.

    Formula (documented so it can be defended in a review):

        base          = max(alert.severity_score * reliability[detector])
        corroboration = min(max_corroboration,
                            sum over additional detectors of
                            corroboration_weight * reliability[detector])
        tactics       = number of distinct ATT&CK tactics on this host
        progression   = (tactics - 1) * tactic_bonus
        chain_bonus   = chain_bonus if Recon + Resource Development + C2 all
                        appear on the same host
        risk          = min(100, base + corroboration + progression + chain_bonus)

    Reliability starts from the values in config.yaml and is intended to be
    replaced by held-out measurements from evaluate.py / week 6.
    """
    cols = [
        "src_ip", "risk_score", "risk_label", "n_alerts", "n_detectors",
        "detectors", "tactics", "top_detector", "top_reason",
    ]
    if alerts_df is None or alerts_df.empty:
        return pd.DataFrame(columns=cols)

    cfg = _cfg(config)
    settings = cfg.risk
    reliability = settings.detector_reliability

    exploded = alerts_df.assign(src_ip=alerts_df["src_ip"].str.split(";")).explode("src_ip")
    exploded["src_ip"] = exploded["src_ip"].astype(str).str.strip()
    exploded = exploded[exploded["src_ip"] != ""]

    rows = []
    for host, grp in exploded.groupby("src_ip", observed=True):
        grp = grp.copy()
        grp["tactic"] = grp.apply(_tactic_for_row, axis=1)
        grp["effective_score"] = grp.apply(
            lambda row: float(row["severity_score"])
            * float(reliability.get(row["detector"], 1.0)),
            axis=1,
        )
        top = grp.sort_values("effective_score", ascending=False).iloc[0]
        detectors = sorted(grp["detector"].unique())
        tactics = [t for t in TACTIC_ORDER if t in set(grp["tactic"])]

        base = float(top["effective_score"])
        additional = [d for d in detectors if d != top["detector"]]
        corroboration = min(
            settings.max_corroboration,
            sum(
                settings.corroboration_weight * float(reliability.get(d, 1.0))
                for d in additional
            ),
        )
        progression = max(0, len(tactics) - 1) * settings.tactic_bonus
        chain = (
            settings.chain_bonus
            if {"Reconnaissance", "Resource Development", "Command and Control"}.issubset(set(tactics))
            else 0.0
        )
        score = min(100.0, base + corroboration + progression + chain)

        rows.append({
            "src_ip": host,
            "risk_score": round(score, 1),
            "risk_label": severity_label(score),
            "n_alerts": int(len(grp)),
            "n_detectors": int(len(detectors)),
            "detectors": ", ".join(detectors),
            "tactics": ", ".join(tactics) if tactics else "Other",
            "top_detector": top["detector"],
            "top_reason": top["reason"],
        })

    out = pd.DataFrame(rows, columns=cols)
    return out.sort_values("risk_score", ascending=False).reset_index(drop=True)


def host_tactic_summary(alerts_df: pd.DataFrame, src_ip: str) -> pd.DataFrame:
    """Which real ATT&CK tactics this host's alerts touch, in tactic order."""
    if alerts_df is None or alerts_df.empty:
        return pd.DataFrame(columns=["tactic", "n_alerts", "max_severity", "detectors"])
    host_alerts = alerts_df[
        alerts_df["src_ip"].apply(lambda s: src_ip in str(s).split(";"))
    ].copy()
    if host_alerts.empty:
        return pd.DataFrame(columns=["tactic", "n_alerts", "max_severity", "detectors"])

    host_alerts["tactic"] = host_alerts.apply(_tactic_for_row, axis=1)
    rows = []
    for tactic, grp in host_alerts.groupby("tactic", observed=True):
        rows.append({
            "tactic": tactic,
            "n_alerts": int(len(grp)),
            "max_severity": float(grp["severity_score"].max()),
            "detectors": ", ".join(sorted(grp["detector"].unique())),
        })
    order = {t: i for i, t in enumerate(TACTIC_ORDER)}
    return pd.DataFrame(rows).sort_values(
        by="tactic", key=lambda s: s.map(lambda t: order.get(t, 99))
    ).reset_index(drop=True)


def host_alert_timeline(alerts_df: pd.DataFrame, src_ip: str) -> pd.DataFrame:
    """This host's alerts in chronological order (the incident narrative)."""
    host_alerts = alerts_df[
        alerts_df["src_ip"].apply(lambda s: src_ip in str(s).split(";"))
    ]
    return host_alerts.sort_values("timestamp").reset_index(drop=True)


# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------

def build_incidents(alerts_df: pd.DataFrame, config=None) -> pd.DataFrame:
    """Group alerts per host into incidents separated by a quiet gap.

    Two alerts from the same host more than ``incident_gap_minutes`` apart
    are different incidents; alerts inside the gap share one incident ID.
    """
    cols = [
        "incident_id", "src_ip", "start", "end", "n_alerts", "risk_score",
        "risk_label", "detectors", "tactics", "alert_ids", "top_reason", "status",
    ]
    if alerts_df is None or alerts_df.empty:
        return pd.DataFrame(columns=cols)

    cfg = _cfg(config)
    gap = pd.Timedelta(minutes=cfg.risk.incident_gap_minutes)
    exploded = alerts_df.assign(src_ip=alerts_df["src_ip"].str.split(";")).explode("src_ip")
    exploded["src_ip"] = exploded["src_ip"].astype(str).str.strip()
    exploded = exploded[exploded["src_ip"] != ""]

    rows = []
    for host, grp in exploded.groupby("src_ip", observed=True):
        grp = grp.sort_values("timestamp").reset_index(drop=True)
        buckets: list[list[int]] = []
        for idx, row in grp.iterrows():
            if not buckets:
                buckets.append([idx])
            elif (row["timestamp"] - grp.loc[buckets[-1][-1], "timestamp"]) <= gap:
                buckets[-1].append(idx)
            else:
                buckets.append([idx])

        for bucket in buckets:
            incident = grp.loc[bucket]
            risk = compute_host_risk(incident, cfg)
            risk_row = risk.iloc[0] if not risk.empty else None
            tactics = sorted(
                {_tactic_for_row(r) for _, r in incident.iterrows()},
                key=lambda t: TACTIC_ORDER.index(t) if t in TACTIC_ORDER else 99,
            )
            rows.append({
                "src_ip": host,
                "start": incident["timestamp"].min(),
                "end": incident["timestamp"].max(),
                "n_alerts": int(len(incident)),
                "risk_score": float(risk_row["risk_score"]) if risk_row is not None else 0.0,
                "risk_label": risk_row["risk_label"] if risk_row is not None else "Low",
                "detectors": ", ".join(sorted(incident["detector"].unique())),
                "tactics": ", ".join(tactics),
                "alert_ids": ", ".join(incident["alert_id"].astype(str)),
                "top_reason": incident.sort_values("severity_score", ascending=False).iloc[0]["reason"],
                "status": "Open",
            })

    out = pd.DataFrame(rows)
    if out.empty:
        return pd.DataFrame(columns=cols)
    out = out.sort_values(["start", "risk_score"]).reset_index(drop=True)
    out.insert(0, "incident_id", [f"INC-{i + 1:04d}" for i in range(len(out))])
    return out[cols]


def incident_alert_timeline(alerts_df: pd.DataFrame, incident_row) -> pd.DataFrame:
    """Chronological alerts belonging to one incident."""
    ids = {
        a.strip() for a in str(incident_row.get("alert_ids", "")).split(",") if a.strip()
    }
    if alerts_df is None or alerts_df.empty:
        return alerts_df
    return alerts_df[alerts_df["alert_id"].isin(ids)].sort_values("timestamp")


# ---------------------------------------------------------------------------
# Verdicts / suppression
# ---------------------------------------------------------------------------

def apply_verdicts(alerts_df: pd.DataFrame, verdicts: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    """Remove alerts an analyst marked false_positive or suppress.

    ``verdicts`` needs ``fingerprint`` and ``verdict`` columns.  Returns
    (remaining_alerts, suppressed_count).
    """
    if alerts_df is None or alerts_df.empty or verdicts is None or verdicts.empty:
        return alerts_df, 0
    if "fingerprint" not in verdicts.columns or "verdict" not in verdicts.columns:
        return alerts_df, 0
    suppressed = set(
        verdicts.loc[
            verdicts["verdict"].isin(["false_positive", "suppress"]), "fingerprint"
        ].astype(str)
    )
    if not suppressed:
        return alerts_df, 0
    keep = ~alerts_df["fingerprint"].astype(str).isin(suppressed)
    return alerts_df[keep].reset_index(drop=True), int((~keep).sum())


def verdict_allowlist(verdicts: pd.DataFrame) -> list[str]:
    """Domains an analyst cleared or suppressed, usable as next-run allowlist."""
    if verdicts is None or verdicts.empty:
        return []
    if not {"domain", "verdict"}.issubset(verdicts.columns):
        return []
    mask = verdicts["verdict"].isin(["false_positive", "suppress"])
    return sorted({
        str(d).strip().lower()
        for d in verdicts.loc[mask, "domain"].dropna()
        if str(d).strip()
    })


# ---------------------------------------------------------------------------
# Auto-generated executive summary
# ---------------------------------------------------------------------------

def generate_executive_summary(raw_df: pd.DataFrame, alerts_df: pd.DataFrame,
                               host_risk_df: pd.DataFrame,
                               incidents_df: pd.DataFrame | None = None) -> str:
    """A few data-derived sentences for the top of a report."""
    n_events = len(raw_df) if raw_df is not None else 0
    n_hosts = raw_df["src_ip"].nunique() if raw_df is not None and not raw_df.empty else 0

    if alerts_df is None or alerts_df.empty:
        return (
            f"Reviewed {n_events:,} DNS queries across {n_hosts} hosts. "
            f"No detector crossed its alert threshold - no follow-up required."
        )

    n_alerts = len(alerts_df)
    n_flagged_hosts = len(host_risk_df) if host_risk_df is not None else 0
    n_critical_hosts = (
        int((host_risk_df["risk_label"] == "Critical").sum())
        if host_risk_df is not None and not host_risk_df.empty else 0
    )
    n_detectors_fired = alerts_df["detector"].nunique()

    lines = [
        f"Reviewed {n_events:,} DNS queries across {n_hosts} hosts. "
        f"{n_alerts} alert(s) raised by {n_detectors_fired} of 8 detectors, "
        f"touching {n_flagged_hosts} host(s)."
    ]

    if incidents_df is not None and not incidents_df.empty:
        lines.append(
            f"Alerts were grouped into {len(incidents_df)} incident(s) using a "
            f"quiet-gap rule; {int((incidents_df['status'] == 'Open').sum())} remain open."
        )

    if n_critical_hosts:
        top_hosts = host_risk_df[host_risk_df["risk_label"] == "Critical"].head(3)
        detail = "; ".join(
            f"{r.src_ip} ({r.n_detectors} detector(s): {r.detectors})"
            for r in top_hosts.itertuples()
        )
        lines.append(
            f"Immediate attention: {n_critical_hosts} host(s) at Critical risk - {detail}."
        )
    else:
        lines.append("No host reached Critical risk; review High-severity items when convenient.")

    multi = (
        host_risk_df[host_risk_df["n_detectors"] > 1]
        if host_risk_df is not None and not host_risk_df.empty else pd.DataFrame()
    )
    if not multi.empty:
        lines.append(
            f"{len(multi)} host(s) were flagged by more than one independent detector, "
            f"which is a stronger signal than any single alert on its own."
        )

    return " ".join(lines)


def risk_formula_text() -> str:
    return (
        "Risk = max(severity x detector reliability) + corroboration for additional "
        "detectors (capped) + 4 points per extra ATT&CK tactic + 8 points when "
        "Reconnaissance, Resource Development and Command and Control all appear "
        "on the same host, capped at 100."
    )
