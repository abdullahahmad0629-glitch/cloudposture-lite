"""SQLite connection + tables (layer 4).  OWNER: Husnain

The table list below is the AGREED data model (CONTRACTS.md section 5). Change it only
after telling the team. You write connect(), init_db() and the get_db() dependency.
Hint: audit_events must be append-only (SQLite triggers can block UPDATE/DELETE).
"""
import json
import sqlite3
from datetime import datetime, timezone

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


def connect() -> sqlite3.Connection:
    """Open the database (creating the data/ folder if needed). Rows behave like dicts."""
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    # check_same_thread=False: FastAPI may run a dependency and its endpoint on different threads.
    conn = sqlite3.connect(str(path), check_same_thread=False, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn



SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS snapshots (
    id          TEXT PRIMARY KEY,
    account     TEXT NOT NULL,
    captured_at TEXT NOT NULL,
    sha256      TEXT NOT NULL UNIQUE,
    asset_count INTEGER NOT NULL,
    uploaded_by TEXT NOT NULL,
    uploaded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    snapshot_id TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    asset_id    TEXT NOT NULL,
    type        TEXT NOT NULL,
    name        TEXT NOT NULL,
    attrs_json  TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, asset_id)
);

CREATE TABLE IF NOT EXISTS scans (
    id               TEXT PRIMARY KEY,
    snapshot_id      TEXT NOT NULL REFERENCES snapshots(id),
    engine_version   TEXT NOT NULL,
    rule_config_json TEXT NOT NULL,
    finding_count    INTEGER NOT NULL,
    duration_ms      REAL NOT NULL,
    created_by       TEXT NOT NULL,
    created_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id             TEXT PRIMARY KEY,
    scan_id        TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    rule_id        TEXT NOT NULL,
    rule_version   TEXT NOT NULL,
    rule_title     TEXT NOT NULL,
    asset_id       TEXT NOT NULL,
    severity       TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    risk_score     REAL NOT NULL,
    score_reason   TEXT NOT NULL,
    reason         TEXT NOT NULL,
    evidence_json  TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'exception', 'remediated')),
    status_note    TEXT,
    status_by      TEXT,
    status_at      TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);

CREATE TABLE IF NOT EXISTS rule_config (
    rule_id     TEXT PRIMARY KEY,
    enabled     INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    params_json TEXT NOT NULL,
    updated_by  TEXT,
    updated_at  TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           TEXT NOT NULL,
    actor        TEXT NOT NULL,
    role         TEXT NOT NULL,
    action       TEXT NOT NULL,
    target       TEXT,
    outcome      TEXT NOT NULL,
    details_json TEXT,
    prev_hash    TEXT NOT NULL,
    hash         TEXT NOT NULL
);
"""



TRIGGERS = """
-- Append-only: the database itself refuses to change or remove audit rows.
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
"""



# Used only if the engine's default_rule_config() is not written yet. Mirrors CONTRACTS.md section 3.
_FALLBACK_RULE_CONFIG = {
    "PUBLIC_STORAGE": {"enabled": True, "params": {}},
    "OPEN_INGRESS": {"enabled": True, "params": {"sensitive_ports": [22, 3389]}},
    "UNENCRYPTED_STORAGE": {"enabled": True, "params": {}},
    "STALE_ACCESS_KEY": {"enabled": True, "params": {"max_age_days": 90}},
    "LOGGING_DISABLED": {"enabled": True, "params": {}},
}


def _default_rule_config() -> dict:
    try:
        from .engine import default_rule_config
        return default_rule_config()
    except NotImplementedError:
        return _FALLBACK_RULE_CONFIG


def init_db() -> None:
    """Create tables (safe to run on every start) and seed rule_config once."""
    conn = connect()
    try:
        conn.executescript(SCHEMA)
        conn.executescript(TRIGGERS)
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for rule_id, cfg in _default_rule_config().items():
            conn.execute(
                "INSERT OR IGNORE INTO rule_config (rule_id, enabled, params_json, updated_by, updated_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (rule_id, int(cfg["enabled"]), json.dumps(cfg["params"], sort_keys=True), "system", now),
            )
        conn.commit()
    finally:
        conn.close()



def get_db():
    """FastAPI dependency: one connection per request.

    Commits at the end even if the request failed with an HTTP error, so audit rows for
    denied/failed requests are kept. Repository write functions also commit/rollback their own
    multi-step changes, so a half-finished import or scan is never stored.
    """
    conn = connect()
    try:
        yield conn
    finally:
        try:
            conn.commit()
        finally:
            conn.close()