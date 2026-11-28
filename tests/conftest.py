"""Shared test helpers.  OWNER: Abdullah

- `client`: the real app on a fresh temporary database, with one admin1 / analyst1 / viewer1 user.
- `login(client, role)`: signs in and returns the headers a POST/PUT/PATCH needs (CSRF token).
- `upload(client, headers, fixture)`: sends a snapshot file to POST /api/snapshots.
- `needs_engine` / `needs_upload`: skip a test until Saad's engine / upload endpoint is merged,
  so the suite stays green now and those tests switch on by themselves later.
"""
import inspect
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
EXPECTED = {k: v for k, v in json.loads((FIXTURES / "expected.json").read_text()).items()
            if not k.startswith("_")}

# Test-only passwords for the temporary database. Never used outside tests.
PASSWORDS = {"admin": "admin-test-pass", "analyst": "analyst-test-pass", "viewer": "viewer-test-pass"}


# ---------------------------------------------------------------- "is it written yet?" checks
def _is_stub(func) -> bool:
    """True while a function's body is still the `raise NotImplementedError` placeholder."""
    try:
        return "raise NotImplementedError" in inspect.getsource(func)
    except (OSError, TypeError):
        return False


def engine_ready() -> bool:
    from app import engine
    from app.engine import inventory, rules, schema, scoring
    stubs = [engine.analyze, inventory.build_inventory, rules.default_rule_config, rules.validate_params,
             scoring.score_finding, scoring.prioritize]
    return not any(_is_stub(f) for f in stubs) and len(schema.Snapshot.model_fields) > 0


def upload_ready() -> bool:
    from app.routers import snapshots
    return engine_ready() and not _is_stub(snapshots.import_snapshot)


needs_engine = pytest.mark.skipif(not engine_ready(), reason="waiting for Saad's engine (app/engine/)")
needs_upload = pytest.mark.skipif(not upload_ready(), reason="waiting for Saad's upload endpoint (snapshots.py)")


# ---------------------------------------------------------------- app + users
@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CPL_DB_PATH", str(tmp_path / "test.db"))
    from app import auth, db, repository
    from app.main import app

    auth.reset_rate_limits()
    with TestClient(app) as c:          # "with" runs startup, which creates the tables
        conn = db.connect()
        for role, password in PASSWORDS.items():
            repository.create_user(conn, f"{role}1", auth.hash_password(password), role)
        conn.close()
        yield c


@pytest.fixture
def conn(client):
    """A direct database connection to the same temporary database (for checks the API can't do)."""
    from app import db
    c = db.connect()
    yield c
    c.close()


def login(client: TestClient, role: str) -> dict:
    r = client.post("/api/auth/login", json={"username": f"{role}1", "password": PASSWORDS[role]})
    assert r.status_code == 200, r.text
    return {"X-CSRF-Token": r.json()["csrf_token"]}


def upload(client: TestClient, headers: dict, fixture: str | None = None, *,
           content: bytes | None = None, filename: str | None = None):
    data = content if content is not None else (FIXTURES / fixture).read_bytes()
    return client.post("/api/snapshots", headers=headers,
                       files={"file": (filename or fixture or "upload.json", data, "application/json")})


def audit_events(client: TestClient) -> list[dict]:
    """Read the audit log as admin (signs the client in as admin1)."""
    login(client, "admin")
    return client.get("/api/admin/audit?limit=1000").json()
