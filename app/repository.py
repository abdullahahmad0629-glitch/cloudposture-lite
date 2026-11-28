"""All SQL lives here (layer 4).  OWNER: Husnain

Rule: ALWAYS use ? placeholders. Never put user input into SQL with f-strings.
IDs are generated here on the server (e.g. uuid.uuid4().hex), never by the client.

Write functions commit their own changes; multi-step writes (snapshot + assets, scan + findings)
are all-or-nothing. Read functions return plain dicts (JSON columns already decoded).
"""
import json
import uuid
from datetime import datetime, timezone

SEVERITY_ORDER = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _new_id() -> str:
    return uuid.uuid4().hex


def _dict(row) -> dict | None:
    return dict(row) if row is not None else None


def create_user(conn, username: str, password_hash: str, role: str) -> str:
    user_id = _new_id()
    conn.execute(
        "INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
        (user_id, username, password_hash, role, _now()),
    )
    conn.commit()
    return user_id


def get_user_by_username(conn, username: str):
    return _dict(conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone())


def get_user(conn, user_id: str):
    return _dict(conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone())



# --- sessions (used by auth.py) -------------------------------------------------------------
# Only the SHA-256 of the session token is stored, so a leaked database cannot be used to log in.

def create_session(conn, token_hash: str, user_id: str, csrf_token: str, expires_at: str) -> None:
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at) VALUES (?, ?, ?, ?)",
        (token_hash, user_id, csrf_token, expires_at),
    )
    conn.commit()


def get_session(conn, token_hash: str):
    """Session joined with its user (username, role), or None."""
    return _dict(conn.execute(
        "SELECT s.token_hash, s.user_id, s.csrf_token, s.expires_at, u.username, u.role "
        "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
        (token_hash,),
    ).fetchone())


def delete_session(conn, token_hash: str) -> None:
    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
    conn.commit()


def delete_expired_sessions(conn, now_iso: str) -> None:
    conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_iso,))
    conn.commit()


def find_snapshot_by_hash(conn, sha256: str):
    return _dict(conn.execute("SELECT * FROM snapshots WHERE sha256 = ?", (sha256,)).fetchone())


def create_snapshot(conn, *, account: str, captured_at: str, sha256: str, assets: list[dict], uploaded_by: str) -> str:
    """Store the snapshot and all its assets together, or nothing at all."""
    snapshot_id = _new_id()
    try:
        conn.execute(
            "INSERT INTO snapshots (id, account, captured_at, sha256, asset_count, uploaded_by, uploaded_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (snapshot_id, account, captured_at, sha256, len(assets), uploaded_by, _now()),
        )
        conn.executemany(
            "INSERT INTO assets (snapshot_id, asset_id, type, name, attrs_json) VALUES (?, ?, ?, ?, ?)",
            [(snapshot_id, a["asset_id"], a["type"], a["name"], json.dumps(a.get("attrs", {}), sort_keys=True))
             for a in assets],
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return snapshot_id


def list_snapshots(conn) -> list[dict]:
    rows = conn.execute("SELECT * FROM snapshots ORDER BY uploaded_at DESC, rowid DESC").fetchall()
    return [dict(r) for r in rows]


def get_snapshot(conn, snapshot_id: str):
    return _dict(conn.execute("SELECT * FROM snapshots WHERE id = ?", (snapshot_id,)).fetchone())


def get_assets(conn, snapshot_id: str) -> list[dict]:
    rows = conn.execute(
        "SELECT asset_id, type, name, attrs_json FROM assets WHERE snapshot_id = ? ORDER BY asset_id",
        (snapshot_id,),
    ).fetchall()
    return [{"asset_id": r["asset_id"], "type": r["type"], "name": r["name"],
             "attrs": json.loads(r["attrs_json"])} for r in rows]



def get_rule_config(conn) -> dict:
    """{rule_id: {"enabled": bool, "params": {...}}} - same shape engine.analyze() expects."""
    rows = conn.execute("SELECT rule_id, enabled, params_json FROM rule_config ORDER BY rule_id").fetchall()
    return {r["rule_id"]: {"enabled": bool(r["enabled"]), "params": json.loads(r["params_json"])} for r in rows}


def update_rule_config(conn, rule_id: str, enabled: bool, params: dict, updated_by: str) -> None:
    conn.execute(
        "INSERT INTO rule_config (rule_id, enabled, params_json, updated_by, updated_at) VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT(rule_id) DO UPDATE SET enabled = excluded.enabled, params_json = excluded.params_json, "
        "updated_by = excluded.updated_by, updated_at = excluded.updated_at",
        (rule_id, int(enabled), json.dumps(params, sort_keys=True), updated_by, _now()),
    )
    conn.commit()



def create_scan(conn, *, snapshot_id: str, engine_version: str, rule_config: dict,
                findings: list[dict], duration_ms: float, created_by: str) -> str:
    """Store a scan with the exact rule config used and all its findings, or nothing at all."""
    scan_id = _new_id()
    try:
        conn.execute(
            "INSERT INTO scans (id, snapshot_id, engine_version, rule_config_json, finding_count, "
            "duration_ms, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (scan_id, snapshot_id, engine_version, json.dumps(rule_config, sort_keys=True),
             len(findings), duration_ms, created_by, _now()),
        )
        conn.executemany(
            "INSERT INTO findings (id, scan_id, rule_id, rule_version, rule_title, asset_id, severity, "
            "risk_score, score_reason, reason, evidence_json, recommendation, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open')",
            [(_new_id(), scan_id, f["rule_id"], f["rule_version"], f["rule_title"], f["asset_id"],
              f["severity"], f["risk_score"], f["score_reason"], f["reason"],
              json.dumps(f["evidence"], sort_keys=True), f["recommendation"]) for f in findings],
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return scan_id


def list_scans(conn, snapshot_id: str | None = None) -> list[dict]:
    sql = ("SELECT s.id, s.snapshot_id, s.engine_version, s.rule_config_json, s.finding_count, "
           "s.duration_ms, s.created_by, s.created_at, sn.account, sn.captured_at "
           "FROM scans s JOIN snapshots sn ON sn.id = s.snapshot_id")
    args: tuple = ()
    if snapshot_id is not None:
        sql += " WHERE s.snapshot_id = ?"
        args = (snapshot_id,)
    sql += " ORDER BY s.created_at DESC, s.rowid DESC"
    out = []
    for r in conn.execute(sql, args).fetchall():
        d = dict(r)
        d["rule_config"] = json.loads(d.pop("rule_config_json"))
        out.append(d)
    return out



def _finding(row) -> dict:
    d = dict(row)
    d["evidence"] = json.loads(d.pop("evidence_json"))
    return d


def list_findings(conn, scan_id: str, *, severity=None, status=None) -> list[dict]:
    """Highest risk first. severity/status are optional filters (values are bound, never inlined)."""
    sql = "SELECT * FROM findings WHERE scan_id = ?"
    args: list = [scan_id]
    if severity is not None:
        sql += " AND severity = ?"
        args.append(severity)
    if status is not None:
        sql += " AND status = ?"
        args.append(status)
    sql += f" ORDER BY risk_score DESC, {SEVERITY_ORDER}, rule_id, asset_id"
    return [_finding(r) for r in conn.execute(sql, args).fetchall()]


def get_finding(conn, finding_id: str):
    row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    return _finding(row) if row is not None else None


def update_finding_status(conn, finding_id: str, status: str, note: str | None, by: str) -> None:
    conn.execute(
        "UPDATE findings SET status = ?, status_note = ?, status_by = ?, status_at = ? WHERE id = ?",
        (status, note, by, _now(), finding_id),
    )
    conn.commit()


def list_audit(conn, limit: int = 100) -> list[dict]:
    """Newest events first. The limit is clamped so a request cannot dump the whole table."""
    limit = max(1, min(int(limit), 1000))
    out = []
    for r in conn.execute("SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?", (limit,)).fetchall():
        d = dict(r)
        raw = d.pop("details_json")
        d["details"] = json.loads(raw) if raw else None
        out.append(d)
    return out


def get_scan(conn, scan_id: str):
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if row is None:
        return None
    d = dict(row)
    d["rule_config"] = json.loads(d.pop("rule_config_json"))
    return d