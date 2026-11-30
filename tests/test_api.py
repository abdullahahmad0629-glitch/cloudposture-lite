"""API + security tests (T-final and misuse cases).  OWNER: Abdullah

Tests marked needs_upload skip until Saad's upload endpoint is merged, then run automatically.
"""
import pytest
from fastapi.testclient import TestClient

from conftest import audit_events, login, needs_upload, upload


# ---------------------------------------------------------------- unauthorized + CSRF
@pytest.mark.parametrize("method,path", [
    pytest.param("GET", "/api/snapshots", marks=needs_upload), ("GET", "/api/scans"), ("POST", "/api/snapshots/x/scan"),
    ("PATCH", "/api/findings/x"), ("GET", "/api/scans/x/export"), ("GET", "/api/auth/me"),
])
def test_not_logged_in_returns_401(client, method, path):
    r = client.request(method, path)
    assert r.status_code == 401 and r.json()["error"]["code"] == "AUTH_REQUIRED"


def test_missing_csrf_token_returns_403(client):
    login(client, "analyst")
    r = client.patch("/api/findings/x", json={"status": "open"})      # no X-CSRF-Token header
    assert r.status_code == 403 and r.json()["error"]["code"] == "CSRF_FAILED"


def test_wrong_csrf_token_returns_403(client):
    login(client, "analyst")
    r = client.patch("/api/findings/x", json={"status": "open"}, headers={"X-CSRF-Token": "guess"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "CSRF_FAILED"


def test_viewer_cannot_change_findings_and_is_audited(client):
    h = login(client, "viewer")
    r = client.patch("/api/findings/x", json={"status": "open"}, headers=h)
    assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"
    assert any(e["action"] == "access_check" and e["actor"] == "viewer1" for e in audit_events(client))


@needs_upload
def test_viewer_upload_returns_403_and_is_audited(client):
    h = login(client, "viewer")
    r = upload(client, h, "clean.json")
    assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"
    assert any(e["action"] == "access_check" and e["actor"] == "viewer1" for e in audit_events(client))


# ---------------------------------------------------------------- login protections
def test_wrong_user_and_wrong_password_look_identical(client):
    r1 = client.post("/api/auth/login", json={"username": "analyst1", "password": "wrong"})
    r2 = client.post("/api/auth/login", json={"username": "nobody", "password": "wrong"})
    assert r1.status_code == r2.status_code == 401 and r1.json() == r2.json()


def test_login_is_rate_limited(client):
    for _ in range(5):
        client.post("/api/auth/login", json={"username": "analyst1", "password": "wrong"})
    r = client.post("/api/auth/login", json={"username": "analyst1", "password": "wrong"})
    assert r.status_code == 429 and r.json()["error"]["code"] == "RATE_LIMITED"


def test_session_cookie_is_httponly_and_samesite(client):
    r = client.post("/api/auth/login", json={"username": "analyst1", "password": "analyst-test-pass"})
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_expired_session_is_rejected(client, conn):
    login(client, "analyst")
    conn.execute("UPDATE sessions SET expires_at = '2000-01-01T00:00:00+00:00'")
    conn.commit()
    r = client.get("/api/auth/me")
    assert r.status_code == 401 and r.json()["error"]["code"] == "SESSION_EXPIRED"


def test_logout_ends_the_session(client):
    h = login(client, "analyst")
    assert client.post("/api/auth/logout", headers=h).status_code == 200
    assert client.get("/api/auth/me").status_code == 401


# ---------------------------------------------------------------- bad uploads (T-final)
@needs_upload
def test_malformed_json_returns_400(client):
    r = upload(client, login(client, "analyst"), "malformed.json")
    assert r.status_code == 400 and r.json()["error"]["code"] == "MALFORMED_JSON"


@needs_upload
def test_invalid_schema_returns_400_without_echoing_secret(client):
    r = upload(client, login(client, "analyst"), "invalid_schema.json")
    assert r.status_code == 400 and r.json()["error"]["code"] == "INVALID_SNAPSHOT"
    assert "FAKE-SECRET" not in r.text


@needs_upload
def test_oversized_file_returns_413(client):
    big = b'{"account": "x", "pad": "' + b"A" * 1_100_000 + b'"}'
    r = upload(client, login(client, "analyst"), content=big, filename="big.json")
    assert r.status_code == 413 and r.json()["error"]["code"] == "FILE_TOO_LARGE"


@needs_upload
def test_wrong_file_type_is_rejected(client):
    r = upload(client, login(client, "analyst"), content=b"MZ\x90\x00", filename="evil.exe")
    assert r.status_code in (400, 415) and r.json()["error"]["code"] == "UNSUPPORTED_FILE_TYPE"


@needs_upload
def test_repeated_submission_returns_409(client):
    h = login(client, "analyst")
    assert upload(client, h, "clean.json").status_code == 201
    r = upload(client, h, "clean.json")
    assert r.status_code == 409 and r.json()["error"]["code"] == "DUPLICATE_SNAPSHOT"


@needs_upload
def test_reformatted_duplicate_returns_409(client):
    import json
    from pathlib import Path
    h = login(client, "analyst")
    assert upload(client, h, "clean.json").status_code == 201
    data = json.loads((Path(__file__).parent.parent / "fixtures" / "clean.json").read_text())
    reformatted = json.dumps(data, indent=4, sort_keys=True).encode()   # same snapshot, new whitespace/order
    r = upload(client, h, content=reformatted, filename="clean-pretty.json")
    assert r.status_code == 409 and r.json()["error"]["code"] == "DUPLICATE_SNAPSHOT"


@needs_upload
def test_invalid_snapshot_names_failed_field_without_value(client):
    bad = b'{"account": "<script>alert(1)</script>", "captured_at": "2026-11-20", "s3_buckets": [{"name": "b", "public_access": false, "encrypted": true}]}'
    r = upload(client, login(client, "analyst"), content=bad, filename="bad.json")
    assert r.status_code == 400 and r.json()["error"]["code"] == "INVALID_SNAPSHOT"
    assert "account" in r.json()["error"]["message"]
    assert "<script>" not in r.text


# ---------------------------------------------------------------- safe failure + injection
@pytest.mark.parametrize("path", [
    "/api/scans/does-not-exist/findings",
    "/api/scans/x' OR '1'='1/findings",            # SQL injection attempt in the id
    "/api/scans/does-not-exist/export",
    "/api/no-such-endpoint",
])
def test_unknown_id_returns_404_json_without_stack_trace(client, path):
    login(client, "analyst")
    r = client.get(path)
    assert r.status_code == 404 and r.json()["error"]["code"] == "NOT_FOUND"
    assert "Traceback" not in r.text and "sqlite" not in r.text.lower()


@pytest.mark.parametrize("query", ["severity=evil", "status=x' OR 1=1--"])
def test_bad_filter_values_are_rejected(client, query):
    login(client, "analyst")
    assert client.get(f"/api/scans/x/findings?{query}").status_code == 400


def test_security_headers_are_set(client):
    r = client.get("/")
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"


# ---------------------------------------------------------------- restart + audit
def test_data_survives_restart(client):
    from app.main import app
    login(client, "analyst")                         # writes a login event to the database
    with TestClient(app) as restarted:               # startup runs again on the same database file
        events = audit_events(restarted)
    assert any(e["action"] == "login" and e["actor"] == "analyst1" for e in events)


@needs_upload
def test_uploaded_snapshot_survives_restart(client):
    from app.main import app
    sid = upload(client, login(client, "analyst"), "clean.json").json()["id"]
    with TestClient(app) as restarted:
        login(restarted, "analyst")
        assert sid in [s["id"] for s in restarted.get("/api/snapshots").json()]


@needs_upload
def test_admin_threshold_change_changes_result_and_is_audited(client):
    h = login(client, "admin")
    sid = upload(client, h, "t4_stale_key.json").json()["id"]
    assert client.post(f"/api/snapshots/{sid}/scan", headers=h).json()["finding_count"] == 1

    r = client.put("/api/admin/rules/STALE_ACCESS_KEY", headers=h,
                   json={"enabled": True, "params": {"max_age_days": 1000}, "confirm": True})
    assert r.status_code == 200
    assert client.post(f"/api/snapshots/{sid}/scan", headers=h).json()["finding_count"] == 0

    change = next(e for e in audit_events(client) if e["action"] == "config_change" and e["outcome"] == "success")
    assert change["details"]["before"]["params"]["max_age_days"] == 90
    assert change["details"]["after"]["params"]["max_age_days"] == 1000


def test_audit_log_cannot_be_edited_and_has_no_passwords(client, conn):
    import sqlite3
    client.post("/api/auth/login", json={"username": "analyst1", "password": "wrong-guess-123"})
    login(client, "analyst")
    assert "wrong-guess-123" not in str(audit_events(client))
    assert "analyst-test-pass" not in str(audit_events(client))
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("UPDATE audit_events SET outcome = 'success'")
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("DELETE FROM audit_events")
