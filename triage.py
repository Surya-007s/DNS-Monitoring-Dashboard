"""
triage.py
=========
Command-line triage for analysts who do not want to use the dashboard.

Verdicts are stored in the local DuckDB store created by ``storage.py`` and are
applied by the dashboard on the next run (``risk.apply_verdicts``).  A
false-positive or suppress verdict also contributes to the next-run allowlist.

Examples:
    python triage.py list --severity Critical
    python triage.py show ALT-0007
    python triage.py verdict ALT-0007 --verdict false_positive --note "known CDN"
    python triage.py allowlist --out allowlist.txt
    python triage.py apply --out data/filtered_alerts.parquet
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from risk import apply_verdicts, verdict_allowlist
from storage import Store


def _store(args) -> Store:
    return Store(args.store)


def cmd_list(args) -> int:
    store = _store(args)
    if not store.has_data:
        print(f"No store at {store.directory}. Run `python storage.py` first.", file=sys.stderr)
        return 2
    frame = store.alerts(
        limit=args.limit, severity=args.severity, detector=args.detector,
        host=args.host, domain=args.domain,
    )
    if frame.empty:
        print("No alerts match those filters.")
        return 0
    columns = ["alert_id", "timestamp", "severity_label", "severity_score",
               "detector", "src_ip", "domain"]
    print(frame[[c for c in columns if c in frame.columns]].to_string(index=False))
    return 0


def cmd_show(args) -> int:
    store = _store(args)
    if not store.alerts_path.exists():
        print(f"No alert store at {store.directory}.", file=sys.stderr)
        return 2
    frame = store.query("SELECT * FROM alerts WHERE alert_id = ?", [args.alert_id])
    if frame.empty:
        print(f"Alert {args.alert_id} not found.", file=sys.stderr)
        return 1
    row = frame.iloc[0]
    for column in frame.columns:
        value = row[column]
        if column == "evidence":
            try:
                value = json.dumps(json.loads(value), indent=2)
            except Exception:
                pass
        print(f"{column}: {value}")
    return 0


def cmd_verdict(args) -> int:
    store = _store(args)
    if not store.alerts_path.exists():
        print(f"No alert store at {store.directory}.", file=sys.stderr)
        return 2
    frame = store.query("SELECT * FROM alerts WHERE alert_id = ?", [args.alert_id])
    if frame.empty:
        print(f"Alert {args.alert_id} not found.", file=sys.stderr)
        return 1
    row = frame.iloc[0]
    store.record_verdict(
        fingerprint=str(row["fingerprint"]),
        verdict=args.verdict,
        alert_id=str(row["alert_id"]),
        domain=str(row.get("domain", "")),
        detector=str(row.get("detector", "")),
        note=args.note,
        analyst=args.analyst,
    )
    print(f"Recorded {args.verdict} for {args.alert_id} ({row['detector']}).")
    return 0


def cmd_allowlist(args) -> int:
    store = _store(args)
    domains = verdict_allowlist(store.verdicts())
    text = "\n".join(domains) + ("\n" if domains else "")
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"Wrote {len(domains)} domain(s) to {args.out}")
    else:
        print(text, end="")
    return 0


def cmd_apply(args) -> int:
    store = _store(args)
    if not store.alerts_path.exists():
        print(f"No alert store at {store.directory}.", file=sys.stderr)
        return 2
    alerts = store.alerts(limit=10_000_000)
    remaining, suppressed = apply_verdicts(alerts, store.verdicts())
    if args.out:
        remaining.to_parquet(args.out, index=False)
        print(f"Wrote {len(remaining)} alert(s) to {args.out} ({suppressed} suppressed)")
    else:
        print(f"{suppressed} of {len(alerts)} alert(s) suppressed; "
              f"{len(remaining)} remain")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--store", default="data/store", help="store directory")
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", parents=[common], help="list alerts")
    p_list.add_argument("--limit", type=int, default=50)
    p_list.add_argument("--severity", default=None)
    p_list.add_argument("--detector", default=None)
    p_list.add_argument("--host", default=None)
    p_list.add_argument("--domain", default=None)
    p_list.set_defaults(func=cmd_list)

    p_show = sub.add_parser("show", parents=[common], help="show one alert with evidence")
    p_show.add_argument("alert_id")
    p_show.set_defaults(func=cmd_show)

    p_verdict = sub.add_parser("verdict", parents=[common], help="record an analyst verdict")
    p_verdict.add_argument("alert_id")
    p_verdict.add_argument("--verdict", required=True,
                           choices=["true_positive", "false_positive", "suppress", "open"])
    p_verdict.add_argument("--note", default="")
    p_verdict.add_argument("--analyst", default="analyst")
    p_verdict.set_defaults(func=cmd_verdict)

    p_allow = sub.add_parser("allowlist", parents=[common], help="export domains cleared by verdicts")
    p_allow.add_argument("--out", default="")
    p_allow.set_defaults(func=cmd_allowlist)

    p_apply = sub.add_parser("apply", parents=[common], help="apply verdicts to the alert set")
    p_apply.add_argument("--out", default="")
    p_apply.set_defaults(func=cmd_apply)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
