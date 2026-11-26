"""
evaluate.py
===========
Scores the detectors against the ``ground_truth_label`` column that
log_generator.py stamps on synthetic data ONLY.  Real captured traffic has no
ground truth, so this returns None on anything else.

Version 2 (week 6):
  * Alert-level precision, recall, F1 and confusion counts, not just recall.
  * Wilson confidence intervals for recall.
  * Multiple generator seeds (including a held-out seed) so thresholds are
    not tuned and evaluated on the same sample.
  * Threshold sweep for precision/recall trade-off review.

Run directly:
    python evaluate.py [path/to/synthetic_log.csv] [--seeds 42 7 99]
"""

from __future__ import annotations

import argparse
import json
import math
import sys

import pandas as pd

from common import split_domain
from detectors import run_all_detectors
from log_parser import load_log

SCENARIO_TO_DETECTOR = {
    "dga": "dga",
    "tunneling": "tunneling",
    "beaconing": "beaconing",
    "nxdomain_flood": "nxdomain_spike",
    "typosquat": "typosquat",
    "fast_flux": "fast_flux",
    "newly_registered": "newly_registered",
    "doh_evasion": "doh_evasion",
}

# nxdomain_spike alerts carry a *sample* of domains, not an exhaustive list,
# so we evaluate that scenario at the host level instead of (host, domain).
HOST_GRANULAR_SCENARIOS = {"nxdomain_flood"}


def wilson_interval(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for a proportion."""
    if total <= 0:
        return 0.0, 0.0
    p = successes / total
    denominator = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denominator
    margin = z * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total) / denominator
    return max(0.0, centre - margin), min(1.0, centre + margin)


def _flagged_pairs_for(alerts_df: pd.DataFrame, detector: str) -> set:
    pairs = set()
    rows = alerts_df[alerts_df["detector"] == detector] if not alerts_df.empty else alerts_df
    for _, row in rows.iterrows():
        ips = str(row["src_ip"]).split(";")
        doms = [split_domain(d)[1] or d for d in str(row["domain"]).split(";")]
        for ip in ips:
            for dom in doms:
                pairs.add((ip.strip(), dom))
    return pairs


def _flagged_hosts_for(alerts_df: pd.DataFrame, detector: str) -> set:
    hosts = set()
    rows = alerts_df[alerts_df["detector"] == detector] if not alerts_df.empty else alerts_df
    for _, row in rows.iterrows():
        hosts.update(h.strip() for h in str(row["src_ip"]).split(";") if h.strip())
    return hosts


def evaluate_against_ground_truth(raw_df: pd.DataFrame, alerts_df: pd.DataFrame):
    """Returns None if raw_df has no usable ground truth, otherwise a dict
    with per-scenario metrics, overall false-positive stats and alert-level
    precision/recall/F1."""
    if raw_df is None or raw_df.empty or "ground_truth_label" not in raw_df.columns:
        return None
    truth = raw_df.dropna(subset=["ground_truth_label"])
    if truth.empty:
        return None
    if alerts_df is None:
        alerts_df = pd.DataFrame(columns=["detector", "src_ip", "domain", "fingerprint"])

    rows = []
    for scenario, detector in SCENARIO_TO_DETECTOR.items():
        gt = truth[truth["ground_truth_label"] == scenario]
        if gt.empty:
            continue

        if scenario in HOST_GRANULAR_SCENARIOS:
            gt_units = set(gt["src_ip"].unique())
            flagged = _flagged_hosts_for(alerts_df, detector)
            attack_units = set(truth.loc[truth["ground_truth_label"] != "benign", "src_ip"].unique())
            unit = "hosts"
        else:
            gt_units = set(zip(gt["src_ip"], gt["registrable_domain"]))
            flagged = _flagged_pairs_for(alerts_df, detector)
            attack_units = set(zip(
                truth.loc[truth["ground_truth_label"] != "benign", "src_ip"],
                truth.loc[truth["ground_truth_label"] != "benign", "registrable_domain"],
            ))
            unit = "(host, domain) pairs"

        caught = gt_units & flagged
        # An alert on a *different* labelled attack domain is not a false
        # positive: e.g. the NRD detector correctly flags the DGA C2 domain
        # because it is also newly registered.  Only units that are benign or
        # unknown count against precision.
        other_attack = (flagged & attack_units) - gt_units
        false_positives = flagged - gt_units - other_attack
        missed = gt_units - flagged
        recall = len(caught) / len(gt_units) if gt_units else 0.0
        # Precision denominator excludes matches on other labelled attack
        # scenarios: they are neither this scenario's TP nor false positives.
        precision = len(caught) / (len(caught) + len(false_positives)) if (caught or false_positives) else 0.0
        f1 = (
            2 * precision * recall / (precision + recall)
            if precision + recall else 0.0
        )
        low, high = wilson_interval(len(caught), len(gt_units))
        rows.append({
            "scenario": scenario,
            "detector": detector,
            "unit": unit,
            "ground_truth_total": len(gt_units),
            "flagged": len(flagged),
            "tp": len(caught),
            "fp": len(false_positives),
            "fn": len(missed),
            "recall": round(recall, 2),
            "precision": round(precision, 2),
            "f1": round(f1, 2),
            "recall_ci_low": round(low, 2),
            "recall_ci_high": round(high, 2),
        })

    # False positives: hosts that are ENTIRELY benign in ground truth but
    # still triggered at least one alert from any detector.
    labels_per_host = truth.groupby("src_ip")["ground_truth_label"].apply(set)
    pure_benign_hosts = set(labels_per_host[labels_per_host == {"benign"}].index)
    flagged_any = set()
    if not alerts_df.empty:
        for _, row in alerts_df.iterrows():
            flagged_any.update(
                h.strip() for h in str(row["src_ip"]).split(";") if h.strip()
            )
    fp_hosts = pure_benign_hosts & flagged_any
    fp_rate = len(fp_hosts) / len(pure_benign_hosts) if pure_benign_hosts else 0.0

    per_scenario = pd.DataFrame(rows)
    overall = {
        "alerts": int(len(alerts_df)),
        "scenarios": int(len(per_scenario)),
        "macro_recall": round(float(per_scenario["recall"].mean()), 3) if not per_scenario.empty else 0.0,
        "macro_precision": round(float(per_scenario["precision"].mean()), 3) if not per_scenario.empty else 0.0,
        "macro_f1": round(float(per_scenario["f1"].mean()), 3) if not per_scenario.empty else 0.0,
    }

    return {
        "per_scenario": per_scenario,
        "overall": overall,
        "false_positive_hosts": sorted(fp_hosts),
        "benign_hosts_total": len(pure_benign_hosts),
        "false_positive_rate": round(fp_rate, 3),
    }


def evaluate_seeds(seeds: list[int], hours: float = 18, benign_hosts: int = 22,
                   config=None) -> dict:
    """Run the generator/evaluator for several seeds, including held-out ones."""
    from log_generator import generate_dataset
    import tempfile
    from pathlib import Path

    per_seed = []
    for seed in seeds:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / f"dns_seed_{seed}.csv"
            generate_dataset(hours=hours, num_benign_hosts=benign_hosts,
                             seed=seed, out_path=str(path))
            raw = load_log(path, config=config)
            alerts = run_all_detectors(raw, config=config)
            result = evaluate_against_ground_truth(raw, alerts)
            if result is None:
                continue
            per_seed.append({
                "seed": seed,
                "alerts": result["overall"]["alerts"],
                "macro_recall": result["overall"]["macro_recall"],
                "macro_precision": result["overall"]["macro_precision"],
                "macro_f1": result["overall"]["macro_f1"],
                "false_positive_rate": result["false_positive_rate"],
            })

    frame = pd.DataFrame(per_seed)
    summary = {}
    if not frame.empty:
        summary = {
            col: {
                "mean": round(float(frame[col].mean()), 3),
                "min": round(float(frame[col].min()), 3),
                "max": round(float(frame[col].max()), 3),
            }
            for col in ["macro_recall", "macro_precision", "macro_f1", "false_positive_rate"]
        }
    return {"per_seed": frame, "summary": summary}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", default="data/dns_log_synthetic.csv")
    parser.add_argument("--seeds", nargs="*", type=int, default=None)
    parser.add_argument("--config", default=None, help="config.yaml to use")
    parser.add_argument("--ml-model", default=None,
                        help="enable the DGA n-gram model at this path for this run")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    from config import get_config
    cfg = get_config(args.config)
    if args.ml_model:
        cfg = cfg.model_copy(deep=True)
        cfg.detectors.dga.use_ml = True
        cfg.detectors.dga.ml_model_path = args.ml_model

    if args.seeds:
        result = evaluate_seeds(args.seeds, config=cfg)
        print(result["per_seed"].to_string(index=False))
        print()
        print(json.dumps(result["summary"], indent=2))
        return

    df = load_log(args.path, config=cfg)
    alerts = run_all_detectors(df, config=cfg)
    result = evaluate_against_ground_truth(df, alerts)
    if result is None:
        print("No ground_truth_label column found - this only works on log_generator.py's synthetic output.")
        return

    if args.json:
        payload = {
            "overall": result["overall"],
            "per_scenario": result["per_scenario"].to_dict(orient="records"),
            "false_positive_rate": result["false_positive_rate"],
            "false_positive_hosts": result["false_positive_hosts"],
        }
        print(json.dumps(payload, indent=2, default=str))
        return

    print(f"{len(df)} events -> {len(alerts)} alerts\n")
    print("Recall / precision / F1 per injected scenario:")
    print(result["per_scenario"].to_string(index=False))
    print()
    print(
        f"False positives: {len(result['false_positive_hosts'])} / "
        f"{result['benign_hosts_total']} purely-benign hosts got at least one "
        f"alert (rate={result['false_positive_rate']})"
    )
    if result["false_positive_hosts"]:
        print("  hosts:", ", ".join(result["false_positive_hosts"]))
    print(f"Macro recall={result['overall']['macro_recall']}  "
          f"precision={result['overall']['macro_precision']}  "
          f"F1={result['overall']['macro_f1']}")


if __name__ == "__main__":
    main()
