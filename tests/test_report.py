"""Export report sanitizing (FR-6), no server needed.  OWNER: Dawood"""
import json
from datetime import datetime, timezone

from app import report

SCAN = {"id": "scan1", "snapshot_id": "snap1", "engine_version": "1.0.0",
        "rule_config_json": json.dumps({"OPEN_INGRESS": {"enabled": True, "params": {"sensitive_ports": [22, 3389]}}}),
        "duration_ms": 1.5, "created_by": "analyst", "created_at": "2026-11-28T10:00:00"}
SNAPSHOT = {"id": "snap1", "account": "demo-company-prod", "captured_at": "2026-11-20",
            "sha256": "0" * 64, "asset_count": 8}


def finding(**over):
    base = {"rule_id": "STALE_ACCESS_KEY", "rule_version": "1", "rule_title": "Stale access key",
            "asset_id": "iam:deploy-bot", "severity": "high", "risk_score": 70, "score_reason": "high = 70",
            "reason": "Access key AKIAEXAMPLEDEPLOY01 is older than 90 days",
            "evidence_json": json.dumps({"field": "access_keys[0].created", "actual": "2026-01-01",
                                         "expected": "within 90 days"}),
            "recommendation": "Rotate the key", "status": "open", "status_note": None}
    base.update(over)
    return base


def build(findings):
    return report.build_report(SCAN, SNAPSHOT, findings, generated_by="analyst",
                               now=datetime(2026, 11, 28, tzinfo=timezone.utc))


def test_full_access_key_ids_are_masked_everywhere():
    text = json.dumps(build([finding(evidence={"actual": "ASIAEXAMPLETEMPKEY9"})]))
    assert "AKIAEXAMPLEDEPLOY01" not in text
    assert "ASIAEXAMPLETEMPKEY9" not in text
    assert "AKIA****OY01" in text


def test_secret_looking_fields_are_dropped():
    f = finding(evidence={"field": "x", "password": "hunter2", "secret_access_key": "abc", "token": "t"})
    text = json.dumps(build([f]))
    for word in ("hunter2", "password", "secret_access_key", '"token"'):
        assert word not in text


def test_summary_counts_and_risk_order():
    body = build([finding(),
                  finding(rule_id="PUBLIC_STORAGE", asset_id="s3:a", severity="critical", risk_score=95,
                          status="exception", status_note="accepted for the demo")])
    assert [f["rule_id"] for f in body["findings"]] == ["PUBLIC_STORAGE", "STALE_ACCESS_KEY"]
    assert body["summary"]["total_findings"] == 2
    assert body["summary"]["by_severity"] == {"critical": 1, "high": 1, "medium": 0, "low": 0}
    assert body["summary"]["by_status"] == {"open": 1, "exception": 1, "remediated": 0}
    assert body["summary"]["max_risk_score"] == 95


def test_report_keeps_scan_context_for_reproducibility():
    body = build([])
    assert body["scan"]["engine_version"] == "1.0.0"
    assert body["scan"]["rule_config"]["OPEN_INGRESS"]["params"]["sensitive_ports"] == [22, 3389]
    assert body["snapshot"]["account"] == "demo-company-prod"
    assert body["report"]["generated_at"].startswith("2026-11-28")
    assert body["findings"] == []


def test_filename_is_safe():
    assert report.report_filename("../../etc", "2026-11-20") == "cloudposture-report-2026-11-20-etc.json"
    assert report.report_filename("abc\r\nX-Evil: 1") == "cloudposture-report-abcX-Evil1.json"
