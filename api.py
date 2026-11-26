"""
api.py
======
Read-only FastAPI service (week 10).

Endpoints:
    GET /health                 (public) store status and counts
    GET /alerts                 filter/paginate alerts
    GET /alerts/{alert_id}      one alert
    GET /hosts                  per-host alert summary
    GET /incidents              alerts grouped into per-host incidents
    GET /stats                  counts by detector / severity
    GET /verdicts               analyst verdicts recorded in the store

Authentication: a static bearer token or ``X-API-Key`` header, compared with
``hmac.compare_digest``.  Set ``DNSMON_API_TOKEN``.  ``api.allow_anonymous``
in config.yaml (or ``DNSMON_API_ALLOW_ANONYMOUS=1``) is for local demos only.

Run:
    uvicorn api:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import hmac
import os
from typing import Any

import pandas as pd
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.encoders import jsonable_encoder

from config import get_config
from risk import build_incidents
from storage import Store, StoreError

app = FastAPI(
    title="DNS Security Monitoring API",
    version="2.0",
    description="Read-only alerts, hosts, incidents and health for the DNS SOC dashboard.",
)


def _store() -> Store:
    cfg = get_config()
    directory = os.environ.get("DNSMON_STORE") or cfg.storage.directory
    return Store(directory)


def _token() -> str:
    cfg = get_config()
    return os.environ.get(cfg.api.token_env, "")


def _anonymous_allowed() -> bool:
    if os.environ.get("DNSMON_API_ALLOW_ANONYMOUS") == "1":
        return True
    return bool(get_config().api.allow_anonymous)


def require_auth(authorization: str | None = Header(default=None),
                 x_api_key: str | None = Header(default=None)) -> None:
    if _anonymous_allowed():
        return
    expected = _token()
    if not expected:
        raise HTTPException(
            status_code=503,
            detail="API token is not configured. Set DNSMON_API_TOKEN.",
        )
    supplied = x_api_key or ""
    if not supplied and authorization and authorization.lower().startswith("bearer "):
        supplied = authorization[7:].strip()
    if not supplied or not hmac.compare_digest(str(supplied), str(expected)):
        raise HTTPException(status_code=401, detail="Invalid or missing API token")


def _records(df: pd.DataFrame) -> list[dict[str, Any]]:
    if df is None or df.empty:
        return []
    clean = df.where(pd.notna(df), None)
    return jsonable_encoder(clean.to_dict(orient="records"))


@app.get("/health")
def health():
    store = _store()
    try:
        summary = store.summary()
        return {"status": "ok", "store": str(store.directory), **summary}
    except Exception as exc:
        return {"status": "degraded", "store": str(store.directory), "error": str(exc)}


@app.get("/alerts", dependencies=[Depends(require_auth)])
def alerts(
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    severity: str | None = None,
    detector: str | None = None,
    host: str | None = None,
    domain: str | None = None,
    since: str | None = None,
    until: str | None = None,
):
    store = _store()
    if not store.has_data:
        raise HTTPException(503, "No store found. Run `python storage.py` first.")
    frame = store.alerts(
        limit=limit, offset=offset, severity=severity, detector=detector,
        host=host, domain=domain, since=since, until=until,
    )
    return {"limit": limit, "offset": offset, "count": len(frame), "items": _records(frame)}


@app.get("/alerts/{alert_id}", dependencies=[Depends(require_auth)])
def alert_detail(alert_id: str):
    store = _store()
    if not store.alerts_path.exists():
        raise HTTPException(503, "No alert store found.")
    frame = store.query("SELECT * FROM alerts WHERE alert_id = ?", [alert_id])
    if frame.empty:
        raise HTTPException(404, f"Alert {alert_id} not found")
    return _records(frame)[0]


@app.get("/hosts", dependencies=[Depends(require_auth)])
def hosts(limit: int = Query(200, ge=1, le=1000), offset: int = Query(0, ge=0)):
    store = _store()
    if not store.alerts_path.exists():
        raise HTTPException(503, "No alert store found.")
    return {"count": limit, "offset": offset, "items": _records(store.hosts(limit, offset))}


@app.get("/incidents", dependencies=[Depends(require_auth)])
def incidents(limit: int = Query(200, ge=1, le=2000)):
    store = _store()
    if not store.alerts_path.exists():
        raise HTTPException(503, "No alert store found.")
    frame = store.alerts(limit=limit)
    result = build_incidents(frame)
    return {"count": len(result), "items": _records(result)}


@app.get("/stats", dependencies=[Depends(require_auth)])
def stats():
    store = _store()
    if not store.has_data:
        raise HTTPException(503, "No store found.")
    summary = store.summary()
    by_detector = store.query(
        "SELECT detector, count(*) AS n, max(severity_score) AS max_score "
        "FROM alerts GROUP BY detector ORDER BY n DESC"
    ) if store.alerts_path.exists() else pd.DataFrame()
    by_severity = store.query(
        "SELECT severity_label, count(*) AS n FROM alerts GROUP BY severity_label"
    ) if store.alerts_path.exists() else pd.DataFrame()
    return {
        "summary": summary,
        "by_detector": _records(by_detector),
        "by_severity": _records(by_severity),
    }


@app.get("/verdicts", dependencies=[Depends(require_auth)])
def verdicts():
    store = _store()
    try:
        return {"items": _records(store.verdicts())}
    except StoreError as exc:
        raise HTTPException(503, str(exc))
