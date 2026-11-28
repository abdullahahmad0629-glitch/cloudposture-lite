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