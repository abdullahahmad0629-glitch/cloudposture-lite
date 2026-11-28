"""FR-3..6: scan, findings (with filters), status change, export.  OWNER: Husnain
Endpoints: see CONTRACTS.md section 7.
"""
import time
from datetime import date
from typing import Literal

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr

from .. import audit, engine, report, repository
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

class FindingUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["open", "exception", "remediated"]
    note: StrictStr | None = Field(default=None, max_length=500)
    confirm: StrictBool = False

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
def update_finding(finding_id: str, body: FindingUpdate,
                   user=Depends(require_roles("admin", "analyst")), conn=Depends(get_db)):
    who = dict(actor=user["username"], role=user["role"], action="finding_status_change", target=finding_id)
    finding = repository.get_finding(conn, finding_id)
    if finding is None:
        _log(conn, **who, outcome="failure", details={"reason": "NOT_FOUND"})
        raise ApiError(404, "NOT_FOUND", "Finding not found.")

    note = body.note.strip() if body.note else None
    if body.status == "exception":     # accepting a risk is a high-impact action
        if not note or len(note) < 10:
            _log(conn, **who, outcome="failure", details={"reason": "NOTE_REQUIRED"})
            raise ApiError(400, "NOTE_REQUIRED", "An exception needs a written reason of at least 10 characters.")
        if not body.confirm:
            _log(conn, **who, outcome="failure", details={"reason": "CONFIRMATION_REQUIRED"})
            raise ApiError(400, "CONFIRMATION_REQUIRED", "Please confirm that you accept this risk.")

    repository.update_finding_status(conn, finding_id, body.status, note, user["username"])
    _log(conn, **who, outcome="success",
         details={"from": finding["status"], "to": body.status, "scan_id": finding["scan_id"],
                  "rule_id": finding["rule_id"], "asset_id": finding["asset_id"], "note": note})
    return repository.get_finding(conn, finding_id)


@router.get("/scans/{scan_id}/export")
def export_report(scan_id: str,
                  user=Depends(require_roles("admin", "analyst")),
                  conn=Depends(get_db)):
    # OWNER: Dawood (rest of this file: Husnain)
    # Roles admin/analyst (server-side check); sanitized JSON report (no full key IDs,
    # no passwords); downloaded as an attachment; every outcome audited.
    who = dict(actor=user["username"], role=user["role"], action="export", target=scan_id)

    scan = repository.get_scan(conn, scan_id)
    if scan is None:
        _log(conn, **who, outcome="failure", details={"reason": "NOT_FOUND"})
        raise ApiError(404, "NOT_FOUND", "Scan not found.")

    snapshot = repository.get_snapshot(conn, scan["snapshot_id"])
    findings = repository.list_findings(conn, scan_id)
    body = report.build_report(scan, snapshot, findings, generated_by=user["username"])

    _log(conn, **who, outcome="success",
         details={"finding_count": body["summary"]["total_findings"], "format": "json"})

    filename = report.report_filename(scan_id, body["snapshot"]["captured_at"])
    return JSONResponse(content=body, headers={
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Cache-Control": "no-store",
    })
