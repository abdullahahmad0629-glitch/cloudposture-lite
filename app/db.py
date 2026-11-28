"""SQLite connection + tables (layer 4).  OWNER: Husnain

The table list below is the AGREED data model (CONTRACTS.md section 5). Change it only
after telling the team. You write connect(), init_db() and the get_db() dependency.
Hint: audit_events must be append-only (SQLite triggers can block UPDATE/DELETE).
"""
from .config import db_path

TABLES = """
users(id, username UNIQUE, password_hash, role in admin|analyst|viewer, created_at)
sessions(token_hash, user_id, csrf_token, expires_at)
snapshots(id, account, captured_at, sha256 UNIQUE, asset_count, uploaded_by, uploaded_at)
assets(snapshot_id, asset_id, type, name, attrs_json)
scans(id, snapshot_id, engine_version, rule_config_json, finding_count, duration_ms, created_by, created_at)
findings(id, scan_id, rule_id, rule_version, rule_title, asset_id, severity, risk_score, score_reason,
         reason, evidence_json, recommendation, status in open|exception|remediated, status_note, status_by, status_at)
rule_config(rule_id, enabled, params_json, updated_by, updated_at)
audit_events(seq, ts, actor, role, action, target, outcome, details_json, prev_hash, hash)
"""


def connect():
    raise NotImplementedError("TODO(Husnain)")


def init_db() -> None:
    raise NotImplementedError("TODO(Husnain): create tables, seed rule_config from engine.default_rule_config()")


def get_db():
    raise NotImplementedError("TODO(Husnain): FastAPI dependency, one connection per request")
