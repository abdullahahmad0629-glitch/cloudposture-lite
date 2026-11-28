"""FR-3..6: scan, findings (with filters), status change, export.  OWNER: Husnain
Endpoints: see CONTRACTS.md section 7.
"""
from fastapi import APIRouter

router = APIRouter(prefix="/api", tags=["scans"])


@router.post("/snapshots/{snapshot_id}/scan", status_code=201)
def run_scan(snapshot_id: str):
    # TODO(Husnain): roles admin/analyst; load assets + rule_config; call engine.analyze (Saad)
    # with as_of = snapshot captured_at; time it; store scan (with engine_version + rule_config)
    # and findings; audit
    raise NotImplementedError


@router.get("/scans")
def list_scans(snapshot_id: str | None = None):
    # TODO(Husnain): scan history, newest first
    raise NotImplementedError


@router.get("/scans/{scan_id}/findings")
def list_findings(scan_id: str, severity: str | None = None, status: str | None = None):
    # TODO(Husnain): filters must only accept the allowed values; highest risk first
    raise NotImplementedError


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
