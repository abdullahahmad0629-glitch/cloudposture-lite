"""FR-3..6: scan, findings (with filters), status change, export.  OWNER: Husnain
Endpoints: see CONTRACTS.md section 7.
"""
import time
from datetime import date
from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr

from .. import audit, engine, repository
from ..auth import require_roles
from ..config import ENGINE_VERSION
from ..db import get_db
from ..errors import ApiError

router = APIRouter(prefix="/api", tags=["scans"])

SEVERITIES = ("critical", "high", "medium", "low")
STATUSES = ("open", "exception", "remediated")


def _log(conn, **kw) -> None:
    try:
        audit.record(conn, **kw)
    except NotImplementedError:   # Abdullah's audit.record is not written yet
        pass


@router.post("/snapshots/{snapshot_id}/scan", status_code=201)
def run_scan(snapshot_id: str, user=Depends(require_roles("admin", "analyst")), conn=Depends(get_db)):
    who = dict(actor=user["username"], role=user["role"], action="scan", target=snapshot_id)
    snapshot = repository.get_snapshot(conn, snapshot_id)
    if snapshot is None:
        _log(conn, **who, outcome="failure", details={"reason": "NOT_FOUND"})
        raise ApiError(404, "NOT_FOUND", "Snapshot not found.")

    assets = repository.get_assets(conn, snapshot_id)
    config = repository.get_rule_config(conn)
    as_of = date.fromisoformat(snapshot["captured_at"])   # snapshot date = "today", so results are reproducible
    try:
        started = time.perf_counter()
        findings = engine.analyze(assets, config, as_of)
        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        scan_id = repository.create_scan(conn, snapshot_id=snapshot_id, engine_version=ENGINE_VERSION,
                                         rule_config=config, findings=findings,
                                         duration_ms=duration_ms, created_by=user["username"])
    except Exception:
        _log(conn, **who, outcome="failure", details={"reason": "INTERNAL_ERROR"})
        raise

    summary = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    _log(conn, **who, outcome="success",
         details={"scan_id": scan_id, "finding_count": len(findings), "duration_ms": duration_ms,
                  "engine_version": ENGINE_VERSION})
    return {"id": scan_id, "snapshot_id": snapshot_id, "engine_version": ENGINE_VERSION,
            "finding_count": len(findings), "duration_ms": duration_ms, "summary": summary}


@router.get("/scans")
def list_scans(snapshot_id: str | None = None, user=Depends(require_roles()), conn=Depends(get_db)):
    return repository.list_scans(conn, snapshot_id)


@router.get("/scans/{scan_id}/findings")
def list_findings(scan_id: str, severity: str | None = None, status: str | None = None,
                  user=Depends(require_roles()), conn=Depends(get_db)):
    if severity is not None and severity not in SEVERITIES:
        raise ApiError(400, "INVALID_REQUEST", "Unknown severity filter.")
    if status is not None and status not in STATUSES:
        raise ApiError(400, "INVALID_REQUEST", "Unknown status filter.")
    if repository.get_scan(conn, scan_id) is None:
        raise ApiError(404, "NOT_FOUND", "Scan not found.")
    return repository.list_findings(conn, scan_id, severity=severity, status=status)


@router.patch("/findings/{finding_id}")
def update_finding(finding_id: str):
    # TODO(Husnain): body {status, note, confirm}; "exception" needs a note (10+ chars) AND
    # confirm=true (NOTE_REQUIRED / CONFIRMATION_REQUIRED); audit from -> to
    raise NotImplementedError


@router.get("/scans/{scan_id}/export")
def export_report(scan_id: str):
    # OWNER: Dawood (rest of this file: Husnain)
    # TODO(Dawood): roles admin/analyst; sanitized JSON report (no full key IDs, no passwords);
    # Content-Disposition: attachment; audit
    raise NotImplementedError