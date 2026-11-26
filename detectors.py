"""
detectors.py
============
Eight DNS-based threat detectors. Each takes the normalized DataFrame from
log_parser.load_log() and returns an "alerts" DataFrame with a consistent
schema:

    alert_id            str    e.g. "ALT-0001" (assigned after all detectors run)
    fingerprint          str    stable hash of detector + host + domain + time
    timestamp            Timestamp
    detector             str
    severity_score       float  0-100
    severity_label       str
    src_ip               str    one IP, or several joined with ";"
    domain               str    flagged domain / query name (samples for NXDOMAIN)
    registrable_domain   str    eTLD+1 derived from ``domain`` (fixes F7)
    reason               str
    mitre_id             str
    mitre_name           str
    tactic               str
    evidence             str    JSON metrics behind the score

Version 2 changes:
  * Thresholds / brands / allowlists come from config.yaml (config.py).
  * DGA and typosquat consult the bundled popular-domain allowlist (F5/F6).
  * Typosquat v2 compares second-level labels, handles homoglyphs, TLD swaps
    and combosquats, and has a benign-lookalike guard.
  * Beaconing is vectorised (grouped diff/std, no per-group Python loop) to
    protect NFR-02 (F8).
  * Fast-flux uses ALL Zeek answer IPs (F2).
  * Alerts are de-duplicated per (host, domain, detector) inside a window.

No detector imports log_generator.py - detection works purely from signals a
real DNS log would contain.
"""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache

import numpy as np
import pandas as pd

from common import (
    DETECTOR_META,
    MITRE_TACTIC,
    MITRE_TECHNIQUES,
    normalise_homoglyphs,
    second_level_label,
    severity_label,
    shannon_entropy,
    split_domain,
    levenshtein,
)

ALERT_COLUMNS = [
    "alert_id", "fingerprint", "timestamp", "detector", "severity_score",
    "severity_label", "src_ip", "domain", "registrable_domain", "reason",
    "mitre_id", "mitre_name", "tactic", "evidence",
]


def _cfg(config):
    if config is not None:
        return config
    from config import get_config
    return get_config()


def _empty_alerts() -> pd.DataFrame:
    return pd.DataFrame(columns=[c for c in ALERT_COLUMNS if c != "alert_id"])


def _alert(detector, domain, src_ip, timestamp, score, reason, mitre_id, evidence):
    score = round(float(max(0.0, min(100.0, score))), 1)
    domain = str(domain or "")
    reg = split_domain(domain)[1] if ";" not in domain else ""
    fp_src = "|".join(sorted(str(src_ip or "").split(";")))
    fingerprint = hashlib.sha1(
        f"{detector}|{fp_src}|{domain}|{pd.Timestamp(timestamp)}".encode("utf-8")
    ).hexdigest()[:16]
    return {
        "fingerprint": fingerprint,
        "timestamp": timestamp,
        "detector": detector,
        "severity_score": score,
        "severity_label": severity_label(score),
        "src_ip": src_ip,
        "domain": domain,
        "registrable_domain": reg,
        "reason": reason,
        "mitre_id": mitre_id,
        "mitre_name": MITRE_TECHNIQUES.get(mitre_id, ""),
        "tactic": MITRE_TACTIC.get(mitre_id, "Other"),
        "evidence": json.dumps(evidence, default=str),
    }


def _to_df(alerts: list) -> pd.DataFrame:
    cols = [c for c in ALERT_COLUMNS if c != "alert_id"]
    if not alerts:
        return pd.DataFrame(columns=cols)
    return pd.DataFrame(alerts, columns=cols)


# ---------------------------------------------------------------------------
# 1. DGA detection - Shannon entropy + n-gram rarity (+ optional ML)
# ---------------------------------------------------------------------------
_REFERENCE_WORDS = [
    "the", "and", "for", "are", "but", "not", "you", "all", "can", "her",
    "was", "one", "our", "out", "day", "get", "has", "him", "his", "how",
    "new", "now", "old", "see", "two", "way", "who", "did", "its", "let",
    "put", "say", "she", "too", "use", "google", "microsoft", "amazon",
    "facebook", "apple", "github", "office", "cloud", "service", "account",
    "secure", "login", "mail", "support", "update", "system", "network",
    "server", "client", "admin", "portal", "internal", "backup", "storage",
    "stream", "video", "photo", "share", "drive", "docs", "sheet", "slide",
    "search", "browser", "mobile", "download", "upload", "content", "media",
    "player", "shop", "store", "payment", "bank", "finance", "invoice",
    "order", "delivery", "news", "weather", "sports", "travel", "hotel",
    "flight", "booking", "ticket", "social", "friend", "message", "chat",
    "group", "event", "calendar", "meeting", "project", "team", "task",
    "report", "dashboard", "monitor", "alert", "status",
]


def _build_common_bigrams(words):
    bigrams = set()
    for word in words:
        for i in range(len(word) - 1):
            bigrams.add(word[i:i + 2])
    return bigrams


_COMMON_BIGRAMS = _build_common_bigrams(_REFERENCE_WORDS)


def _rare_bigram_ratio(label: str) -> float:
    """Fraction of a label's letter-pairs absent from the reference vocabulary."""
    segments = [seg for seg in label.split("-") if len(seg) >= 2]
    if not segments:
        return 0.0
    total, rare = 0, 0
    for seg in segments:
        bigrams = [seg[i:i + 2] for i in range(len(seg) - 1)]
        total += len(bigrams)
        rare += sum(1 for bg in bigrams if bg not in _COMMON_BIGRAMS)
    return rare / total if total else 0.0


def detect_dga(df: pd.DataFrame, min_label_len: int | None = None,
               score_threshold: float | None = None, config=None) -> pd.DataFrame:
    """Flags registrable domains whose second-level label looks algorithmically
    generated: high character entropy, mostly-unseen letter pairs, and
    (secondarily) a high digit ratio."""
    if df is None or df.empty:
        return _empty_alerts()
    cfg = _cfg(config)
    settings = cfg.detectors.dga
    min_label_len = settings.min_label_len if min_label_len is None else min_label_len
    score_threshold = settings.score_threshold if score_threshold is None else score_threshold
    allow = set(cfg.allowlists.domains)

    grouped = df.groupby("registrable_domain", observed=True).agg(
        n_queries=("timestamp", "count"),
        last_seen=("timestamp", "max"),
        hosts=("src_ip", lambda s: sorted(set(s))),
        nxdomain_ratio=("response_code", lambda s: (s == "NXDOMAIN").mean()),
    ).reset_index()

    candidates = []
    for _, row in grouped.iterrows():
        domain = row["registrable_domain"]
        if not domain or domain in allow:
            continue
        label = second_level_label(domain) or domain.split(".")[0]
        if len(label) < min_label_len:
            continue
        candidates.append((row, domain, label))

    ml_scores = {}
    if settings.use_ml and candidates:
        try:
            from dga_model import score_labels
            ml_scores = score_labels(
                [label for _, _, label in candidates],
                settings.ml_model_path,
            )
        except Exception:
            ml_scores = {}

    alerts = []
    for row, domain, label in candidates:
        ent = shannon_entropy(label)
        rare_ratio = _rare_bigram_ratio(label)
        digit_ratio = sum(ch.isdigit() for ch in label) / len(label)
        norm_entropy = min(ent / 5.17, 1.0)  # log2(36) ceiling for [a-z0-9]

        heuristic = 100 * (0.45 * norm_entropy + 0.40 * rare_ratio + 0.15 * digit_ratio)
        if "-" in label:
            # Real DGA output is almost always one contiguous alphanumeric
            # string; a hyphen is mild evidence against classic DGA.
            heuristic *= 0.7

        ml_prob = ml_scores.get(label)
        score = heuristic
        if ml_prob is not None and ml_prob >= settings.ml_min_probability:
            score = max(score, 100.0 * ml_prob)

        if score < score_threshold:
            continue

        reason = (
            f"Label '{label}' looks algorithmically generated: entropy "
            f"{ent:.2f} bits/char, {rare_ratio * 100:.0f}% of letter-pairs "
            f"are uncommon in English, {digit_ratio * 100:.0f}% digits."
        )
        if ml_prob is not None:
            reason += f" Character n-gram model probability {ml_prob:.2f}."

        evidence = {
            "entropy_bits_per_char": round(ent, 2),
            "rare_bigram_ratio": round(rare_ratio, 2),
            "digit_ratio": round(digit_ratio, 2),
            "heuristic_score": round(heuristic, 1),
            "n_queries": int(row["n_queries"]),
            "nxdomain_ratio": round(float(row["nxdomain_ratio"]), 2),
        }
        if ml_prob is not None:
            evidence["ml_probability"] = round(float(ml_prob), 3)

        alerts.append(_alert(
            detector="dga", domain=domain, src_ip=";".join(row["hosts"][:5]),
            timestamp=row["last_seen"], score=score, reason=reason,
            mitre_id="T1568.002", evidence=evidence,
        ))
    return _to_df(alerts)


# ---------------------------------------------------------------------------
# 2. DNS tunneling detection
# ---------------------------------------------------------------------------

def detect_tunneling(df: pd.DataFrame, min_queries: int | None = None,
                     score_threshold: float | None = None, config=None) -> pd.DataFrame:
    """Flags (host, domain) pairs where data looks smuggled through subdomain
    labels: long, high-entropy, almost-always-unique labels, TXT/NULL skew,
    a high query rate and large query sizes."""
    if df is None or df.empty:
        return _empty_alerts()
    cfg = _cfg(config)
    settings = cfg.detectors.tunneling
    min_queries = settings.min_queries if min_queries is None else min_queries
    score_threshold = settings.score_threshold if score_threshold is None else score_threshold

    candidates = df[df["subdomain_label_count"] > 0]
    if candidates.empty:
        return _empty_alerts()

    grouped = candidates.groupby(["src_ip", "registrable_domain"], observed=True).agg(
        n=("timestamp", "size"),
        first_seen=("timestamp", "min"),
        last_seen=("timestamp", "max"),
        avg_len=("subdomain_len", "mean"),
        txt_null_ratio=("query_type", lambda s: s.isin(["TXT", "NULL"]).mean()),
        unique_ratio=("subdomain", lambda s: s.nunique() / max(len(s), 1)),
        avg_size=("query_size_bytes", "mean"),
    ).reset_index()
    grouped = grouped[grouped["n"] >= min_queries]
    if grouped.empty:
        return _empty_alerts()

    hosts_per_domain = candidates.groupby("registrable_domain", observed=True)["src_ip"].nunique()

    alerts = []
    for _, row in grouped.iterrows():
        src_ip, domain = row["src_ip"], row["registrable_domain"]
        duration_min = max(
            (row["last_seen"] - row["first_seen"]).total_seconds() / 60.0, 1 / 60
        )
        rate = row["n"] / duration_min
        grp = candidates[
            (candidates["src_ip"] == src_ip)
            & (candidates["registrable_domain"] == domain)
        ]
        unique_subs = grp["subdomain"].dropna().unique()
        avg_entropy = float(np.mean([
            shannon_entropy(s.replace(".", "")) for s in unique_subs
        ])) if len(unique_subs) else 0.0

        length_score = min(float(row["avg_len"]) / 50.0, 1.0)
        rate_score = min(rate / 10.0, 1.0)
        entropy_score = min(avg_entropy / 4.5, 1.0)
        size_score = min(float(row["avg_size"]) / 120.0, 1.0)
        host_score = min(float(hosts_per_domain.get(domain, 1)) / 10.0, 1.0)

        weights = {
            "length": 0.22, "txt": 0.18, "rate": 0.18, "unique": 0.18,
            "entropy": 0.12, "size": 0.06, "hosts": settings.cross_host_weight,
        }
        total_weight = sum(weights.values())
        score = 100 * (
            weights["length"] * length_score
            + weights["txt"] * float(row["txt_null_ratio"])
            + weights["rate"] * rate_score
            + weights["unique"] * float(row["unique_ratio"])
            + weights["entropy"] * entropy_score
            + weights["size"] * size_score
            + weights["hosts"] * host_score
        ) / total_weight

        if float(row["unique_ratio"]) < settings.min_unique_ratio:
            continue
        if score < score_threshold:
            continue

        reason = (
            f"{int(row['n'])} queries to {domain} from {src_ip} in "
            f"{duration_min:.1f} min ({rate:.1f}/min). Avg subdomain length "
            f"{row['avg_len']:.0f} chars, {row['unique_ratio'] * 100:.0f}% unique "
            f"labels, {row['txt_null_ratio'] * 100:.0f}% TXT/NULL queries - "
            f"consistent with data encoded into query names."
        )
        alerts.append(_alert(
            detector="tunneling", domain=domain, src_ip=src_ip,
            timestamp=row["last_seen"], score=score, reason=reason,
            mitre_id="T1071.004",
            evidence={
                "n_queries": int(row["n"]),
                "avg_subdomain_len_chars": round(float(row["avg_len"]), 1),
                "queries_per_min": round(float(rate), 2),
                "unique_label_ratio": round(float(row["unique_ratio"]), 2),
                "txt_null_ratio": round(float(row["txt_null_ratio"]), 2),
                "avg_subdomain_entropy": round(avg_entropy, 2),
                "avg_query_size_bytes": round(float(row["avg_size"]), 1),
                "hosts_using_domain": int(hosts_per_domain.get(domain, 1)),
            },
        ))
    return _to_df(alerts)


# ---------------------------------------------------------------------------
# 3. Beaconing detection - vectorised inter-query interval regularity
# ---------------------------------------------------------------------------

def detect_beaconing(df: pd.DataFrame, min_queries: int | None = None,
                     cv_threshold: float | None = None,
                     score_threshold: float | None = None,
                     config=None) -> pd.DataFrame:
    """Flags (host, query name) pairs queried at a suspiciously regular
    cadence. Vectorised: one grouped diff + grouped sum of squares instead of
    a Python loop per pair (F8)."""
    if df is None or df.empty:
        return _empty_alerts()
    cfg = _cfg(config)
    settings = cfg.detectors.beaconing
    min_queries = settings.min_queries if min_queries is None else min_queries
    cv_threshold = settings.cv_threshold if cv_threshold is None else cv_threshold
    score_threshold = settings.score_threshold if score_threshold is None else score_threshold

    ordered = df[["src_ip", "query_name", "timestamp"]].sort_values(
        ["src_ip", "query_name", "timestamp"]
    )
    ordered = ordered.assign(
        interval=ordered.groupby(["src_ip", "query_name"], observed=True)["timestamp"]
        .diff().dt.total_seconds()
    )
    intervals = ordered.dropna(subset=["interval"])
    intervals = intervals[intervals["interval"] >= 0]
    if intervals.empty:
        return _empty_alerts()

    intervals = intervals.assign(interval_sq=intervals["interval"] ** 2)
    stats = intervals.groupby(["src_ip", "query_name"], observed=True).agg(
        n_intervals=("interval", "size"),
        mean=("interval", "mean"),
        sq_sum=("interval_sq", "sum"),
        last_seen=("timestamp", "max"),
        first_seen=("timestamp", "min"),
    ).reset_index()

    stats = stats[(stats["n_intervals"] + 1) >= min_queries]
    stats = stats[stats["mean"] > 0]
    if stats.empty:
        return _empty_alerts()

    n = stats["n_intervals"].astype(float)
    variance = (stats["sq_sum"] / n) - (stats["mean"] ** 2)
    variance = variance.clip(lower=0)
    stats["std"] = np.sqrt(variance)
    stats["cv"] = stats["std"] / stats["mean"]
    stats = stats[stats["cv"] <= cv_threshold]
    stats = stats[stats["mean"] <= settings.max_interval_sec]
    if stats.empty:
        return _empty_alerts()

    known_pollers = set(cfg.allowlists.known_pollers)

    alerts = []
    for _, row in stats.iterrows():
        src_ip, query_name = row["src_ip"], row["query_name"]
        reg = split_domain(query_name)[1]
        if query_name in known_pollers or reg in known_pollers:
            continue
        n_queries = int(row["n_intervals"]) + 1
        cv = float(row["cv"])
        mean_iv = float(row["mean"])
        regularity_score = max(0.0, 1 - (cv / cv_threshold))
        count_score = min(n_queries / 50.0, 1.0)
        score = 100 * (0.7 * regularity_score + 0.3 * count_score)
        if score < score_threshold:
            continue

        reason = (
            f"{src_ip} queried {query_name} {n_queries} times at highly regular "
            f"~{mean_iv:.0f}s intervals (±{row['std']:.1f}s, CV={cv:.2f}) - "
            f"a classic automated check-in rhythm. Some legitimate background "
            f"services also poll on a fixed schedule; corroborate before "
            f"treating this as confirmed C2."
        )
        alerts.append(_alert(
            detector="beaconing", domain=query_name, src_ip=src_ip,
            timestamp=row["last_seen"], score=score, reason=reason,
            mitre_id="T1071.004",
            evidence={
                "n_queries": n_queries,
                "mean_interval_sec": round(mean_iv, 1),
                "std_interval_sec": round(float(row["std"]), 2),
                "coefficient_of_variation": round(cv, 3),
                "dominant_interval_sec": round(mean_iv, 1),
                "first_seen": str(row["first_seen"]),
            },
        ))
    return _to_df(alerts)


# ---------------------------------------------------------------------------
# 4. NXDOMAIN spike detection - sliding window per host
# ---------------------------------------------------------------------------

def detect_nxdomain_spike(df: pd.DataFrame, window_minutes: float | None = None,
                          count_threshold: int | None = None,
                          min_total: int | None = None, config=None) -> pd.DataFrame:
    """Flags hosts producing a burst of NXDOMAIN responses inside a short
    sliding window - DGA churn or subdomain brute force."""
    if df is None or df.empty:
        return _empty_alerts()
    cfg = _cfg(config)
    settings = cfg.detectors.nxdomain_spike
    window_minutes = settings.window_minutes if window_minutes is None else window_minutes
    count_threshold = settings.count_threshold if count_threshold is None else count_threshold
    min_total = settings.min_total if min_total is None else min_total

    nx = df[df["response_code"] == "NXDOMAIN"]
    if nx.empty:
        return _empty_alerts()

    window_seconds = int(window_minutes * 60)
    alerts = []
    host_totals = df.groupby("src_ip", observed=True).size()

    for src_ip, grp in nx.groupby("src_ip", observed=True):
        grp = grp.sort_values("timestamp")
        n = len(grp)
        if n < min_total:
            continue

        # np.searchsorted is the vectorised equivalent of the old two-pointer
        # loop: for each start index, how many events fall inside the window.
        ts = grp["timestamp"].values.astype("datetime64[s]").astype("int64")
        right = np.searchsorted(ts, ts + window_seconds, side="right")
        counts = right - np.arange(n)
        max_pos = int(np.argmax(counts))
        max_count = int(counts[max_pos])
        if max_count < count_threshold:
            continue

        max_left = max_pos
        max_right = int(right[max_pos]) - 1
        host_total = int(host_totals.get(src_ip, 0))
        ratio = n / host_total if host_total else 0.0
        window_end = grp["timestamp"].iloc[max_right]
        window_slice = grp.iloc[max_left:max_right + 1]
        top_domains = window_slice["query_name"].value_counts().head(3).index.tolist()

        score = 100 * min(1.0, 0.6 * (max_count / (count_threshold * 2)) + 0.4 * ratio)
        reason = (
            f"{max_count} NXDOMAIN responses from {src_ip} within a "
            f"{window_minutes:.0f}-minute window ({ratio * 100:.0f}% of all its "
            f"queries never resolved). Sample failed lookups: {', '.join(top_domains)}."
        )
        alerts.append(_alert(
            detector="nxdomain_spike", domain=";".join(top_domains), src_ip=src_ip,
            timestamp=window_end, score=score, reason=reason,
            mitre_id="T1590.002",
            evidence={
                "max_nxdomain_in_window": max_count,
                "window_minutes": window_minutes,
                "host_nxdomain_ratio": round(float(ratio), 2),
                "total_nxdomain_events": n,
                "window_start": str(grp["timestamp"].iloc[max_left]),
            },
        ))
    return _to_df(alerts)


# ---------------------------------------------------------------------------
# 5. Typosquat detection v2
# ---------------------------------------------------------------------------

def _domain_parts(domain: str) -> tuple[str, str]:
    label = second_level_label(domain)
    reg = split_domain(domain)[1]
    if label and reg.startswith(label + "."):
        tld = reg[len(label) + 1:]
    else:
        tld = reg.split(".", 1)[1] if "." in reg else ""
    return label, tld


def _typosquat_match(label: str, tld: str, domain: str, brands: list[str],
                     cfg) -> dict | None:
    settings = cfg.detectors.typosquat
    benign_labels = set(cfg.allowlists.benign_labels)
    normalised = normalise_homoglyphs(label)
    compact = label.replace("-", "")

    if label in benign_labels:
        return None

    best = None
    for brand in brands:
        brand_label, brand_tld = _domain_parts(brand)
        if not brand_label or len(brand_label) < settings.min_brand_len:
            continue
        if domain == brand:
            continue

        match_type, distance = None, None

        # 1. Homoglyph / leetspeak: paypa1, micr0soft, rn/vv tricks.
        if normalised == brand_label and label != brand_label:
            match_type = "homoglyph"
            score = settings.homoglyph_score

        # 2. Combosquat: brand plus a keyword (paypal-secure, secure-paypal).
        elif (
            len(compact) - len(brand_label) >= 3
            and (compact.startswith(brand_label) or compact.endswith(brand_label))
            and brand_label not in benign_labels
        ):
            match_type = "combosquat"
            score = settings.combosquat_score

        # 3. TLD swap: same label, different suffix (google.net, apple.co).
        elif label == brand_label and tld != brand_tld:
            match_type = "tld_swap"
            score = settings.tld_swap_score

        # 4. Edit distance, with a length and first-letter guard to keep
        #    ordinary words out of the alert stream.
        elif (
            len(label) >= settings.min_brand_len
            and abs(len(label) - len(brand_label)) <= 2
            and label[:1] == brand_label[:1]
        ):
            d = levenshtein(label, brand_label)
            if 1 <= d <= settings.max_distance:
                match_type = "edit_distance"
                distance = d
                score = settings.edit_score - (d - 1) * settings.distance_penalty

        if match_type is None:
            continue
        if best is None or score > best["score"]:
            best = {
                "score": score, "match_type": match_type, "brand": brand,
                "distance": distance, "normalised_label": normalised,
            }

    return best


def detect_typosquatting(df: pd.DataFrame, max_distance: int | None = None,
                         config=None) -> pd.DataFrame:
    """Flags queried domains that impersonate a watched brand through an edit,
    a homoglyph, a TLD swap or a brand-plus-keyword combo."""
    if df is None or df.empty:
        return _empty_alerts()
    cfg = _cfg(config)
    settings = cfg.detectors.typosquat
    max_distance = settings.max_distance if max_distance is None else max_distance
    if max_distance != settings.max_distance:
        # Explicit argument wins without mutating the shared config.
        cfg = cfg.model_copy(deep=True)
        cfg.detectors.typosquat.max_distance = max_distance
        settings = cfg.detectors.typosquat

    allow = set(cfg.allowlists.domains)
    brands = list(cfg.allowlists.brands)
    domains = [
        d for d in df["registrable_domain"].dropna().unique()
        if d and "." in d and d not in allow
    ]

    alerts = []
    for domain in domains:
        label, tld = _domain_parts(domain)
        if not label:
            continue
        match = _typosquat_match(label, tld, domain, brands, cfg)
        if match is None or match["score"] < settings.score_threshold:
            continue

        grp = df[df["registrable_domain"] == domain]
        hosts = sorted(grp["src_ip"].unique())
        reason = (
            f"'{domain}' matches watched brand '{match['brand']}' via "
            f"{match['match_type'].replace('_', ' ')}"
        )
        if match["distance"]:
            reason += f" (edit distance {match['distance']})"
        reason += " - a common phishing / brand-impersonation pattern."

        alerts.append(_alert(
            detector="typosquat", domain=domain, src_ip=";".join(hosts[:5]),
            timestamp=grp["timestamp"].max(), score=match["score"], reason=reason,
            mitre_id="T1583.001",
            evidence={
                "match_type": match["match_type"],
                "matched_brand": match["brand"],
                "edit_distance": match["distance"],
                "normalised_label": match["normalised_label"],
                "n_queries": int(len(grp)),
            },
        ))
    return _to_df(alerts)


# ---------------------------------------------------------------------------
# 6. Fast-flux DNS detection
# ---------------------------------------------------------------------------

def detect_fast_flux(df: pd.DataFrame, min_resolved: int | None = None,
                     min_distinct_ips: int | None = None,
                     score_threshold: float | None = None,
                     config=None) -> pd.DataFrame:
    """Flags domains resolving to many distinct IPs with short TTLs.

    Uses the complete ``response_ips`` list from Zeek, not just the first
    answer (fixes F2)."""
    if df is None or df.empty:
        return _empty_alerts()
    cfg = _cfg(config)
    settings = cfg.detectors.fast_flux
    min_resolved = settings.min_resolved if min_resolved is None else min_resolved
    min_distinct_ips = settings.min_distinct_ips if min_distinct_ips is None else min_distinct_ips
    score_threshold = settings.score_threshold if score_threshold is None else score_threshold

    resolved = df[df["response_code"] == "NOERROR"].copy()
    if resolved.empty:
        return _empty_alerts()

    if "response_ips" in resolved.columns:
        exploded = resolved.explode("response_ips")
        exploded = exploded[exploded["response_ips"].notna()]
        exploded = exploded[exploded["response_ips"].astype(str) != ""]
    else:
        exploded = resolved[resolved["response_ip"] != ""].copy()
        exploded["response_ips"] = exploded["response_ip"]

    if exploded.empty:
        return _empty_alerts()

    lookups = resolved.groupby("registrable_domain", observed=True).agg(
        n_resolved=("timestamp", "size"),
        last_seen=("timestamp", "max"),
        avg_ttl=("ttl", "mean"),
        hosts=("src_ip", lambda s: sorted(set(s))),
    )
    distinct = exploded.groupby("registrable_domain", observed=True)["response_ips"].nunique()
    lookups["distinct_ips"] = distinct

    alerts = []
    for domain, row in lookups.iterrows():
        n = int(row["n_resolved"])
        distinct_ips = int(row["distinct_ips"])
        if n < min_resolved or distinct_ips < min_distinct_ips:
            continue

        ip_ratio = distinct_ips / n
        avg_ttl = float(row["avg_ttl"]) if pd.notna(row["avg_ttl"]) else 0.0
        ip_score = min(ip_ratio * 1.5, 1.0)
        if avg_ttl <= settings.short_ttl_sec:
            ttl_score = 1.0
        else:
            ttl_score = max(0.0, 1 - (avg_ttl - settings.short_ttl_sec) / 3600)
        volume_score = min(distinct_ips / 10.0, 1.0)

        score = 100 * (0.40 * ip_score + 0.30 * ttl_score + 0.30 * volume_score)
        if score < score_threshold:
            continue

        hosts = row["hosts"]
        reason = (
            f"{domain} resolved to {distinct_ips} different IPs across {n} lookups "
            f"(avg TTL {avg_ttl:.0f}s) - consistent with a fast-flux proxy layer "
            f"rotating front-end IPs to resist takedown/blocklisting."
        )
        alerts.append(_alert(
            detector="fast_flux", domain=domain, src_ip=";".join(hosts[:5]),
            timestamp=row["last_seen"], score=score, reason=reason,
            mitre_id="T1568.001",
            evidence={
                "distinct_ips": distinct_ips,
                "n_resolved_queries": n,
                "unique_ip_ratio": round(float(ip_ratio), 2),
                "avg_ttl_sec": round(avg_ttl, 1),
            },
        ))
    return _to_df(alerts)


# ---------------------------------------------------------------------------
# 7. Newly-registered-domain (NRD) risk detection
# ---------------------------------------------------------------------------

def detect_newly_registered_domain(df: pd.DataFrame, max_age_days: float | None = None,
                                   score_threshold: float | None = None,
                                   config=None) -> pd.DataFrame:
    """Flags recently registered domains that are already being queried.

    Uses ``domain_age_days`` (real/cached RDAP) when present, otherwise the
    legacy simulated ``first_registered_days_ago``. Unknown age never alerts
    (week 7 requirement)."""
    if df is None or df.empty:
        return _empty_alerts()
    cfg = _cfg(config)
    settings = cfg.detectors.newly_registered
    max_age_days = settings.max_age_days if max_age_days is None else max_age_days
    score_threshold = settings.score_threshold if score_threshold is None else score_threshold

    age_col = "domain_age_days" if "domain_age_days" in df.columns else "first_registered_days_ago"
    if age_col not in df.columns:
        return _empty_alerts()

    candidates = df.dropna(subset=[age_col])
    if candidates.empty:
        return _empty_alerts()

    grouped = candidates.groupby("registrable_domain", observed=True).agg(
        age_days=(age_col, "first"),
        n_queries=("timestamp", "count"),
        last_seen=("timestamp", "max"),
        hosts=("src_ip", lambda s: sorted(set(s))),
    ).reset_index()

    alerts = []
    for _, row in grouped.iterrows():
        age = float(row["age_days"])
        if age > max_age_days:
            continue
        freshness_score = 1 - (age / max_age_days)
        volume_score = min(int(row["n_queries"]) / 15.0, 1.0)
        score = 100 * (0.75 * freshness_score + 0.25 * volume_score)
        if score < score_threshold:
            continue

        domain = row["registrable_domain"]
        reason = (
            f"{domain} was (per registration data) created only {age:.0f} day(s) ago "
            f"and is already being queried {int(row['n_queries'])} time(s) from inside "
            f"the network - legitimate services are rarely adopted this quickly."
        )
        alerts.append(_alert(
            detector="newly_registered", domain=domain, src_ip=";".join(row["hosts"][:5]),
            timestamp=row["last_seen"], score=score, reason=reason,
            mitre_id="T1583.001",
            evidence={"age_days": round(age, 1), "n_queries": int(row["n_queries"])},
        ))
    return _to_df(alerts)


# ---------------------------------------------------------------------------
# 8. Encrypted-DNS (DoH/DoT) evasion detection
# ---------------------------------------------------------------------------

def detect_doh_evasion(df: pd.DataFrame, score: float | None = None,
                       config=None) -> pd.DataFrame:
    """Flags hosts resolving a known public DoH provider (watchlist, not
    traffic inspection - DoH payloads are encrypted by design)."""
    if df is None or df.empty:
        return _empty_alerts()
    cfg = _cfg(config)
    score = cfg.detectors.doh_evasion.score if score is None else score
    providers = set(cfg.allowlists.doh_providers)

    hits = df[df["query_name"].isin(providers)]
    if hits.empty:
        return _empty_alerts()

    alerts = []
    for src_ip, grp in hits.groupby("src_ip", observed=True):
        resolved = sorted(grp["query_name"].unique())
        reason = (
            f"{src_ip} resolved {len(resolved)} known public DoH provider(s) "
            f"({', '.join(resolved)}) - {int(len(grp))} quer"
            f"{'y' if len(grp) == 1 else 'ies'} total. Traffic sent over DoH "
            f"afterwards would be invisible to standard DNS logging."
        )
        alerts.append(_alert(
            detector="doh_evasion", domain=";".join(resolved), src_ip=src_ip,
            timestamp=grp["timestamp"].max(), score=score, reason=reason,
            mitre_id="T1071.004",
            evidence={"providers": resolved, "n_queries": int(len(grp))},
        ))
    return _to_df(alerts)


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

DETECTOR_FUNCS = {
    "dga": detect_dga,
    "tunneling": detect_tunneling,
    "beaconing": detect_beaconing,
    "nxdomain_spike": detect_nxdomain_spike,
    "typosquat": detect_typosquatting,
    "fast_flux": detect_fast_flux,
    "newly_registered": detect_newly_registered_domain,
    "doh_evasion": detect_doh_evasion,
}

DETECTOR_REGISTRY = {
    name: {"func": func, "meta": DETECTOR_META.get(name, {})}
    for name, func in DETECTOR_FUNCS.items()
}


def dedupe_alerts(alerts: pd.DataFrame, window_minutes: float = 30.0) -> pd.DataFrame:
    """Keep one alert per (host, domain, detector) inside a time window.

    Without this, a host that beacons for hours produces one alert per
    detector run in streaming mode; the SOC only needs one ticket until the
    analyst clears it.
    """
    if alerts is None or alerts.empty or window_minutes <= 0:
        return alerts
    alerts = alerts.sort_values("timestamp").reset_index(drop=True)
    window = pd.Timedelta(minutes=window_minutes)
    last_seen: dict[tuple, pd.Timestamp] = {}
    keep = []
    for idx, row in alerts.iterrows():
        key = (
            row["detector"], str(row["src_ip"]), str(row["registrable_domain"] or row["domain"])
        )
        previous = last_seen.get(key)
        if previous is not None and (row["timestamp"] - previous) <= window:
            continue
        last_seen[key] = row["timestamp"]
        keep.append(idx)
    return alerts.loc[keep].reset_index(drop=True)


def run_all_detectors(df: pd.DataFrame, config=None,
                      detector_names: list[str] | None = None,
                      apply_dedupe: bool = True) -> pd.DataFrame:
    """Runs enabled detectors and returns one alerts table, highest severity
    first, with sequential SOC-ticket-style IDs (ALT-0001, ...)."""
    if df is None or df.empty:
        return pd.DataFrame(columns=ALERT_COLUMNS)

    cfg = _cfg(config)
    names = detector_names or list(DETECTOR_FUNCS)
    pieces = []
    errors = []
    for name in names:
        func = DETECTOR_FUNCS.get(name)
        if func is None:
            continue
        settings = getattr(cfg.detectors, name, None)
        if settings is not None and not getattr(settings, "enabled", True):
            continue
        try:
            piece = func(df, config=cfg)
        except Exception as exc:  # keep other detectors usable
            if cfg.ingest.strict:
                raise
            errors.append(f"{name}: {exc}")
            continue
        if piece is not None and not piece.empty:
            pieces.append(piece)

    if not pieces:
        return pd.DataFrame(columns=ALERT_COLUMNS)

    alerts = pd.concat(pieces, ignore_index=True)
    if apply_dedupe:
        alerts = dedupe_alerts(alerts, cfg.detectors.dedupe_window_minutes)
    alerts = alerts.sort_values(
        ["severity_score", "timestamp"], ascending=[False, True]
    ).reset_index(drop=True)
    alerts.insert(0, "alert_id", [f"ALT-{i + 1:04d}" for i in range(len(alerts))])
    alerts.attrs["detector_errors"] = errors
    return alerts[ALERT_COLUMNS]


if __name__ == "__main__":
    import sys
    from log_parser import load_log

    path = sys.argv[1] if len(sys.argv) > 1 else "data/dns_log_synthetic.csv"
    events = load_log(path)
    result = run_all_detectors(events)
    print(f"{len(events)} events -> {len(result)} alerts")
    if result.attrs.get("detector_errors"):
        print("Detector errors:", result.attrs["detector_errors"])
    if not result.empty:
        print(result["detector"].value_counts())
        print()
        print(result.drop(columns=["evidence"]).head(15).to_string())
