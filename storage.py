"""
storage.py
==========
Parquet + DuckDB storage layer (week 3).

Why: the original dashboard kept every raw row in memory and re-hashed the
whole DataFrame on each cache miss (F8), and large logs could not be filtered
without reloading.  This module writes normalised events and alerts to
Parquet and exposes a small SQL query surface through DuckDB, so the
dashboard / API can page and aggregate without holding a million rows in
Python.

Usage:
    from storage import build_store, Store
    build_store(raw_df, alerts_df, "data/store")
    store = Store("data/store")
    store.alerts(severity="Critical", limit=50)
    store.summary()

CLI:
    python storage.py --input data/dns_log_synthetic.csv --out data/store
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

try:
    import duckdb
except Exception:  # pragma: no cover - optional at import time
    duckdb = None


class StoreError(RuntimeError):
    pass


def _sql_path(path: Path) -> str:
    return str(path.resolve()).replace("'", "''")


class Store:
    """Read/write façade over a directory of Parquet files + DuckDB."""

    def __init__(self, directory: str | os.PathLike = "data/store"):
        self.directory = Path(directory)
        self.events_path = self.directory / "events.parquet"
        self.alerts_path = self.directory / "alerts.parquet"
        self.db_path = self.directory / "dnsmon.duckdb"
        self.directory.mkdir(parents=True, exist_ok=True)

    # -- writing ---------------------------------------------------------
    def write_events(self, events: pd.DataFrame, chunk_size: int = 200_000) -> int:
        if events is None or events.empty:
            return 0
        self._write_parquet(events, self.events_path, chunk_size)
        self._refresh_views()
        return len(events)

    def write_alerts(self, alerts: pd.DataFrame, chunk_size: int = 200_000) -> int:
        if alerts is None or alerts.empty:
            # Still create an empty file so views are valid.
            alerts = pd.DataFrame(columns=[
                "alert_id", "fingerprint", "timestamp", "detector",
                "severity_score", "severity_label", "src_ip", "domain",
                "registrable_domain", "reason", "mitre_id", "mitre_name",
                "tactic", "evidence",
            ])
        self._write_parquet(alerts, self.alerts_path, chunk_size)
        self._refresh_views()
        return len(alerts)

    def write(self, events: pd.DataFrame, alerts: pd.DataFrame | None = None,
              chunk_size: int = 200_000) -> "Store":
        self.write_events(events, chunk_size)
        if alerts is not None:
            self.write_alerts(alerts, chunk_size)
        return self

    def _write_parquet(self, df: pd.DataFrame, path: Path, chunk_size: int):
        # pyarrow handles list columns (response_ips / answer_ttls) natively;
        # only coerce scalar object columns, otherwise a list becomes the
        # string "['1.2.3.4']" and downstream explode() breaks.
        df = df.copy()
        for col in df.columns:
            if df[col].dtype != object:
                continue
            values = df[col].dropna()
            if values.map(lambda v: isinstance(v, (list, tuple, dict))).any():
                continue
            try:
                df[col] = df[col].astype("string")
            except Exception:
                pass
        try:
            df.to_parquet(path, index=False, compression="zstd")
        except Exception:
            # Fallback for pathological object columns.
            df = df.map(lambda v: json.dumps(v, default=str) if isinstance(v, (list, dict)) else v)
            df.to_parquet(path, index=False, compression="zstd")

    # -- querying --------------------------------------------------------
    def connect(self):
        if duckdb is None:
            raise StoreError("duckdb is not installed; pip install duckdb")
        con = duckdb.connect(str(self.db_path))
        self._refresh_views(con)
        return con

    def _refresh_views(self, con=None):
        if duckdb is None:
            return
        own = con is None
        con = con or duckdb.connect(str(self.db_path))
        try:
            if self.events_path.exists():
                con.execute(
                    f"CREATE OR REPLACE VIEW events AS "
                    f"SELECT * FROM read_parquet('{_sql_path(self.events_path)}')"
                )
            if self.alerts_path.exists():
                con.execute(
                    f"CREATE OR REPLACE VIEW alerts AS "
                    f"SELECT * FROM read_parquet('{_sql_path(self.alerts_path)}')"
                )
            con.execute(
                "CREATE TABLE IF NOT EXISTS verdicts ("
                "fingerprint VARCHAR, alert_id VARCHAR, domain VARCHAR, "
                "detector VARCHAR, verdict VARCHAR, note VARCHAR, "
                "analyst VARCHAR, created_at TIMESTAMP)"
            )
        finally:
            if own:
                con.close()

    def query(self, sql: str, params: list | tuple | None = None) -> pd.DataFrame:
        con = self.connect()
        try:
            return con.execute(sql, params or []).fetchdf()
        finally:
            con.close()

    @property
    def has_data(self) -> bool:
        return self.events_path.exists() or self.alerts_path.exists()

    def _filters(self, clauses: list[str], params: list, **kwargs):
        if kwargs.get("severity"):
            clauses.append("severity_label = ?")
            params.append(kwargs["severity"])
        if kwargs.get("detector"):
            clauses.append("detector = ?")
            params.append(kwargs["detector"])
        if kwargs.get("host"):
            clauses.append("list_contains(string_split(src_ip, ';'), ?)")
            params.append(kwargs["host"])
        if kwargs.get("domain"):
            clauses.append(
                "(domain ILIKE ? OR registrable_domain ILIKE ?)"
            )
            params.extend([f"%{kwargs['domain']}%", f"%{kwargs['domain']}%"])
        if kwargs.get("since"):
            clauses.append("timestamp >= ?")
            params.append(pd.Timestamp(kwargs["since"]).to_pydatetime())
        if kwargs.get("until"):
            clauses.append("timestamp <= ?")
            params.append(pd.Timestamp(kwargs["until"]).to_pydatetime())
        return clauses, params

    def alerts(self, limit: int = 200, offset: int = 0, **filters) -> pd.DataFrame:
        if not self.alerts_path.exists():
            return pd.DataFrame()
        clauses, params = self._filters([], [], **filters)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT * FROM alerts {where} "
            f"ORDER BY severity_score DESC, timestamp ASC LIMIT ? OFFSET ?"
        )
        params.extend([int(limit), int(offset)])
        return self.query(sql, params)

    def events(self, limit: int = 200, offset: int = 0, **filters) -> pd.DataFrame:
        if not self.events_path.exists():
            return pd.DataFrame()
        clauses, params = self._filters([], [], **filters)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM events {where} ORDER BY timestamp LIMIT ? OFFSET ?"
        params.extend([int(limit), int(offset)])
        return self.query(sql, params)

    def summary(self) -> dict:
        if not self.has_data:
            return {"events": 0, "alerts": 0, "hosts": 0, "domains": 0}
        out = {}
        if self.events_path.exists():
            row = self.query(
                "SELECT count(*) AS events, count(DISTINCT src_ip) AS hosts, "
                "count(DISTINCT registrable_domain) AS domains, "
                "min(timestamp) AS first_seen, max(timestamp) AS last_seen "
                "FROM events"
            ).iloc[0]
            out.update({
                "events": int(row["events"]),
                "hosts": int(row["hosts"]),
                "domains": int(row["domains"]),
                "first_seen": str(row["first_seen"]),
                "last_seen": str(row["last_seen"]),
            })
        if self.alerts_path.exists():
            row = self.query(
                "SELECT count(*) AS alerts, "
                "sum(CASE WHEN severity_label = 'Critical' THEN 1 ELSE 0 END) AS critical "
                "FROM alerts"
            ).iloc[0]
            out["alerts"] = int(row["alerts"])
            out["critical_alerts"] = int(row["critical"] or 0)
        return out

    def hosts(self, limit: int = 200, offset: int = 0) -> pd.DataFrame:
        if not self.alerts_path.exists():
            return pd.DataFrame()
        return self.query(
            """
            SELECT host AS src_ip,
                   count(*) AS n_alerts,
                   max(severity_score) AS max_severity,
                   count(DISTINCT detector) AS n_detectors,
                   string_agg(DISTINCT detector, ', ') AS detectors
            FROM (
                SELECT unnest(string_split(src_ip, ';')) AS host, *
                FROM alerts
            )
            GROUP BY host
            ORDER BY max_severity DESC, n_alerts DESC
            LIMIT ? OFFSET ?
            """,
            [int(limit), int(offset)],
        )

    # -- verdicts --------------------------------------------------------
    def record_verdict(self, fingerprint: str, verdict: str, alert_id: str = "",
                       domain: str = "", detector: str = "", note: str = "",
                       analyst: str = "analyst") -> None:
        if verdict not in {"true_positive", "false_positive", "suppress", "open"}:
            raise ValueError(f"Unknown verdict: {verdict}")
        con = self.connect()
        try:
            con.execute(
                "INSERT INTO verdicts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [fingerprint, alert_id, domain, detector, verdict, note,
                 analyst, datetime.now(timezone.utc).replace(tzinfo=None)],
            )
        finally:
            con.close()

    def verdicts(self) -> pd.DataFrame:
        con = self.connect()
        try:
            return con.execute("SELECT * FROM verdicts ORDER BY created_at").fetchdf()
        finally:
            con.close()

    def reset(self):
        for path in (self.events_path, self.alerts_path):
            if path.exists():
                path.unlink()
        if self.db_path.exists():
            self.db_path.unlink()


def build_store(events: pd.DataFrame, alerts: pd.DataFrame | None = None,
                directory: str | os.PathLike = "data/store",
                chunk_size: int = 200_000) -> Store:
    store = Store(directory)
    store.write(events, alerts, chunk_size=chunk_size)
    return store


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default="data/dns_log_synthetic.csv")
    parser.add_argument("--format", default="auto")
    parser.add_argument("--out", default="data/store")
    parser.add_argument("--no-alerts", action="store_true")
    args = parser.parse_args()

    from detectors import run_all_detectors
    from log_parser import load_log

    events = load_log(args.input, fmt=args.format)
    alerts = None if args.no_alerts else run_all_detectors(events)
    store = build_store(events, alerts, args.out)
    print(f"Wrote {len(events)} events"
          + (f" and {len(alerts)} alerts" if alerts is not None else "")
          + f" to {store.directory}")
    print(json.dumps(store.summary(), indent=2, default=str))


if __name__ == "__main__":
    main()
