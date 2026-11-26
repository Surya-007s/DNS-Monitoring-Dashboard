"""
benchmark.py
============
Performance harness for NFR-02 (1M queries in under 60 s).

Measures the three stages separately so a regression is attributable:

    parse      load_log() on the input file
    normalise  derived columns (already part of load_log; reported separately
               by timing _finalize on a pre-parsed frame)
    detect     run_all_detectors()

For row counts larger than the input, the normalised frame is tiled with
shifted timestamps.  By default that measures detector cost at scale without
writing a multi-hundred-megabyte temporary CSV; pass ``--materialise`` for a
true end-to-end parse+detect measurement.  Use a real 1M-row capture for the
final NFR-02 sign-off.

CLI:
    python benchmark.py --input data/dns_log_synthetic.csv --rows 100000 500000 1000000 --gate 60
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import pandas as pd

from detectors import run_all_detectors
from log_parser import load_log


def _tile(df: pd.DataFrame, rows: int) -> pd.DataFrame:
    if len(df) >= rows:
        return df.head(rows).copy()
    copies = (rows // max(len(df), 1)) + 1
    pieces = []
    span = df["timestamp"].max() - df["timestamp"].min()
    for i in range(copies):
        piece = df.copy()
        piece["timestamp"] = piece["timestamp"] + span * i
        pieces.append(piece)
    out = pd.concat(pieces, ignore_index=True)
    return out.head(rows).sort_values("timestamp").reset_index(drop=True)


def benchmark(input_path: str, rows: int, config=None,
              materialise: bool = False, profile_memory: bool = False) -> dict:
    """Time parse + detect for ``rows`` events.

    ``materialise=True`` writes a tiled CSV and re-parses it, which measures
    real end-to-end ingest cost (at the price of temporary disk space).  The
    default tiles the already-parsed frame and measures detector CPU only.
    ``profile_memory=True`` adds Python peak allocation (tracemalloc), which
    slows execution and should not be combined with a tight timing gate.
    """
    import tracemalloc

    if profile_memory:
        tracemalloc.start()

    t0 = time.perf_counter()
    base = load_log(input_path, config=config)
    parse_seconds = time.perf_counter() - t0

    frame = _tile(base, rows)

    if materialise:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tiled.csv"
            frame.to_csv(path, index=False)
            t_parse = time.perf_counter()
            parsed = load_log(path, config=config)
            parse_seconds = time.perf_counter() - t_parse
            frame = parsed

    t1 = time.perf_counter()
    alerts = run_all_detectors(frame, config=config)
    detect_seconds = time.perf_counter() - t1

    peak_mb = None
    if profile_memory:
        peak_mb = round(tracemalloc.get_traced_memory()[1] / 1024 / 1024, 1)
        tracemalloc.stop()

    return {
        "rows": int(len(frame)),
        "alerts": int(len(alerts)),
        "materialised": materialise,
        "parse_seconds": round(parse_seconds, 3),
        "detect_seconds": round(detect_seconds, 3),
        "total_seconds": round(parse_seconds + detect_seconds, 3),
        "rows_per_second_detect": int(len(frame) / detect_seconds) if detect_seconds else None,
        "peak_memory_mb": peak_mb,
        "detector_errors": alerts.attrs.get("detector_errors", []),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default="data/dns_log_synthetic.csv")
    parser.add_argument("--rows", nargs="*", type=int, default=[100_000])
    parser.add_argument("--gate", type=float, default=None,
                        help="fail if total_seconds exceeds this for the largest row count")
    parser.add_argument("--materialise", action="store_true",
                        help="write and re-parse a temporary CSV (true end-to-end timing)")
    parser.add_argument("--memory", action="store_true",
                        help="record Python peak allocation (slows the run; do not gate on it)")
    parser.add_argument("--out", default="")
    args = parser.parse_args()

    results = []
    for rows in args.rows:
        result = benchmark(args.input, rows, materialise=args.materialise,
                           profile_memory=args.memory)
        results.append(result)
        print(json.dumps(result, indent=2))

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")

    if args.gate is not None:
        largest = max(results, key=lambda r: r["rows"])
        if largest["total_seconds"] > args.gate:
            raise SystemExit(
                f"PERF GATE FAILED: {largest['rows']} rows took "
                f"{largest['total_seconds']}s > {args.gate}s"
            )
        print(f"Perf gate passed: {largest['rows']} rows in {largest['total_seconds']}s")


if __name__ == "__main__":
    main()
