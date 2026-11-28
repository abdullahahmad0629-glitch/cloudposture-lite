"""FR-6 export: build a sanitized JSON report for one scan.  OWNER: Dawood

Pure functions only (no web code, no database) so they are easy to test.
Sanitizing rules:
- access key IDs (AKIA... / ASIA...) are masked to AKIA****XYZ1 wherever they appear
- fields that look like passwords, secrets, tokens or sessions are dropped entirely
- internal columns (password_hash, *_json raw strings, status_by user ids) are not copied as-is
"""
import json
import re
from datetime import datetime, timezone

from .config import ENGINE_VERSION

REPORT_FORMAT_VERSION = "1.0"

# AWS access key IDs: 4-letter prefix + 16 upper-case letters/digits. Already masked
# values (AKIA****XYZ1) contain '*' and therefore do not match.
_KEY_ID = re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{12,}\b")
_SENSITIVE_KEY = re.compile(
    r"(pass(word|wd)?|secret|token|session|cookie|credential|private[_-]?key|api[_-]?key|csrf)", re.I)

SEVERITY_ORDER = ("critical", "high", "medium", "low")
STATUSES = ("open", "exception", "remediated")


def mask_key_id(value: str) -> str:
    """AKIAEXAMPLEDEPLOY01 -> AKIA****OY01"""
    return _KEY_ID.sub(lambda m: m.group(0)[:4] + "****" + m.group(0)[-4:], value)


def sanitize(value):
    """Recursively copy a JSON-like value, masking key IDs and dropping secret-looking fields."""
    if isinstance(value, dict):
        return {k: sanitize(v) for k, v in value.items() if not _SENSITIVE_KEY.search(str(k))}
    if isinstance(value, (list, tuple)):
        return [sanitize(v) for v in value]
    if isinstance(value, str):
        return mask_key_id(value)
    return value


def _load(value, default):
    """Columns may arrive as parsed objects or as the raw *_json text from SQLite."""
    if value is None:
        return default
    if isinstance(value, (str, bytes)):
        try:
            return json.loads(value)
        except ValueError:
            return default
    return value


def _get(row, *names, default=None):
    """Read the first present column from a dict or sqlite3.Row."""
    keys = row.keys() if hasattr(row, "keys") else ()
    for name in names:
        if name in keys and row[name] is not None:
            return row[name]
    return default


def _finding(f) -> dict:
    return {
        "rule_id": _get(f, "rule_id"),
        "rule_version": _get(f, "rule_version"),
        "rule_title": _get(f, "rule_title"),
        "asset_id": _get(f, "asset_id"),
        "severity": _get(f, "severity"),
        "risk_score": _get(f, "risk_score"),
        "score_reason": _get(f, "score_reason"),
        "reason": _get(f, "reason"),
        "evidence": _load(_get(f, "evidence", "evidence_json"), {}),
        "recommendation": _get(f, "recommendation"),
        "status": _get(f, "status", default="open"),
        "status_note": _get(f, "status_note"),
        "status_at": _get(f, "status_at"),
    }


def build_report(scan, snapshot, findings, *, generated_by: str, now: datetime | None = None) -> dict:
    """Return the export document for one scan. Every value passes through sanitize()."""
    now = now or datetime.now(timezone.utc)
    items = sorted((_finding(f) for f in findings),
                   key=lambda f: (-(f["risk_score"] or 0), f["rule_id"] or "", f["asset_id"] or ""))

    by_severity = {s: 0 for s in SEVERITY_ORDER}
    by_status = {s: 0 for s in STATUSES}
    for f in items:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1

    report = {
        "report": {
            "format_version": REPORT_FORMAT_VERSION,
            "tool": "CloudPosture Lite",
            "generated_at": now.isoformat(timespec="seconds"),
            "generated_by": generated_by,
        },
        "snapshot": {
            "id": _get(snapshot, "id") if snapshot is not None else _get(scan, "snapshot_id"),
            "account": _get(snapshot, "account") if snapshot is not None else None,
            "captured_at": _get(snapshot, "captured_at") if snapshot is not None else None,
            "sha256": _get(snapshot, "sha256") if snapshot is not None else None,
            "asset_count": _get(snapshot, "asset_count") if snapshot is not None else None,
        },
        "scan": {
            "id": _get(scan, "id"),
            "created_at": _get(scan, "created_at"),
            "created_by": _get(scan, "created_by"),
            "engine_version": _get(scan, "engine_version", default=ENGINE_VERSION),
            "duration_ms": _get(scan, "duration_ms"),
            "rule_config": _load(_get(scan, "rule_config", "rule_config_json"), {}),
        },
        "summary": {
            "total_findings": len(items),
            "by_severity": by_severity,
            "by_status": by_status,
            "max_risk_score": max((f["risk_score"] or 0 for f in items), default=0),
        },
        "findings": items,
    }
    return sanitize(report)


def report_filename(scan_id: str, captured_at: str | None = None) -> str:
    """Safe download name: only letters, digits, '-', '_' and '.'."""
    safe_id = re.sub(r"[^A-Za-z0-9_-]", "", str(scan_id))[:32] or "scan"
    safe_date = re.sub(r"[^0-9-]", "", str(captured_at or ""))[:10]
    return f"cloudposture-report-{safe_date + '-' if safe_date else ''}{safe_id}.json"
