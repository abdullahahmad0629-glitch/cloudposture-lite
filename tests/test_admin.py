"""Admin endpoint tests: rules settings, audit log, chain verification.  OWNER: Abdullah

The rule-change tests swap in a small stand-in validator, so they run before Saad's
validate_params exists; test_real_validator_rejects_bad_values uses his real one once merged.
"""
import pytest

from app import engine
from conftest import audit_events, login, needs_engine

STALE = "/api/admin/rules/STALE_ACCESS_KEY"
GOOD = {"enabled": True, "params": {"max_age_days": 1000}, "confirm": True}


def fake_validate(rule_id, params):
    if rule_id == "STALE_ACCESS_KEY":
        v = params.get("max_age_days")
        if set(params) != {"max_age_days"} or type(v) is not int or not 1 <= v <= 3650:
            raise ValueError("max_age_days must be a whole number between 1 and 3650")
    return params


@pytest.fixture
def validator(monkeypatch):
    monkeypatch.setattr(engine, "validate_params", fake_validate)


def stale_rule(client):
    return next(r for r in client.get("/api/admin/rules").json() if r["rule_id"] == "STALE_ACCESS_KEY")


# ---------------------------------------------------------------- who may use these endpoints
@pytest.mark.parametrize("path", ["/api/admin/rules", "/api/admin/audit", "/api/admin/audit/verify"])
def test_not_signed_in_gets_401(client, path):
    r = client.get(path)
    assert r.status_code == 401 and r.json()["error"]["code"] == "AUTH_REQUIRED"


@pytest.mark.parametrize("role", ["analyst", "viewer"])
@pytest.mark.parametrize("path", ["/api/admin/rules", "/api/admin/audit", "/api/admin/audit/verify"])
def test_non_admin_gets_generic_403(client, role, path):
    login(client, role)
    r = client.get(path)
    assert r.status_code == 403
    assert r.json() == {"error": {"code": "FORBIDDEN", "message": "You do not have permission to do this."}}


def test_non_admin_rule_change_is_refused_and_audited(client, validator):
    h = login(client, "analyst")
    assert client.put(STALE, headers=h, json=GOOD).status_code == 403
    events = audit_events(client)
    assert any(e["action"] == "access_check" and e["outcome"] == "denied" and e["actor"] == "analyst1"
               for e in events)
    assert stale_rule(client)["params"] == {"max_age_days": 90}      # nothing changed


# ---------------------------------------------------------------- GET /rules
def test_lists_all_five_rules_with_metadata(client):
    login(client, "admin")
    rules = {r["rule_id"]: r for r in client.get("/api/admin/rules").json()}
    assert set(rules) == {"PUBLIC_STORAGE", "OPEN_INGRESS", "UNENCRYPTED_STORAGE",
                          "STALE_ACCESS_KEY", "LOGGING_DISABLED"}
    assert rules["STALE_ACCESS_KEY"]["severity"] == "high"
    assert rules["STALE_ACCESS_KEY"]["test"] == "T4"
    assert rules["STALE_ACCESS_KEY"]["params"] == {"max_age_days": 90}
    assert all(r["enabled"] is True for r in rules.values())


# ---------------------------------------------------------------- PUT /rules/{id}
def test_valid_change_is_saved_and_audited_with_before_and_after(client, validator):
    h = login(client, "admin")
    r = client.put(STALE, headers=h, json=GOOD)
    assert r.status_code == 200 and r.json()["params"] == {"max_age_days": 1000}
    assert stale_rule(client)["params"] == {"max_age_days": 1000}

    change = next(e for e in audit_events(client) if e["action"] == "config_change" and e["outcome"] == "success")
    assert change["target"] == "STALE_ACCESS_KEY"
    assert change["details"]["before"]["params"] == {"max_age_days": 90}
    assert change["details"]["after"]["params"] == {"max_age_days": 1000}


def test_rule_can_be_disabled(client, validator):
    h = login(client, "admin")
    client.put(STALE, headers=h, json={"enabled": False, "params": {"max_age_days": 90}, "confirm": True})
    assert stale_rule(client)["enabled"] is False


def test_change_without_confirmation_is_refused(client, validator):
    h = login(client, "admin")
    r = client.put(STALE, headers=h, json={**GOOD, "confirm": False})
    assert r.status_code == 400 and r.json()["error"]["code"] == "CONFIRMATION_REQUIRED"
    assert stale_rule(client)["params"] == {"max_age_days": 90}


def test_change_without_csrf_token_is_refused(client, validator):
    login(client, "admin")
    assert client.put(STALE, json=GOOD).status_code == 403


def test_unknown_rule_gives_404(client, validator):
    h = login(client, "admin")
    r = client.put("/api/admin/rules/NOT_A_RULE", headers=h, json=GOOD)
    assert r.status_code == 404 and r.json()["error"]["code"] == "NOT_FOUND"


@pytest.mark.parametrize("bad", [
    {"enabled": True, "params": {"max_age_days": -5}, "confirm": True},      # out of range
    {"enabled": True, "params": {"max_age_days": "90"}, "confirm": True},    # string, not number
    {"enabled": True, "params": {"max_age_days": 90, "x": 1}, "confirm": True},  # extra param
])
def test_invalid_values_are_refused_and_audited(client, validator, bad):
    h = login(client, "admin")
    r = client.put(STALE, headers=h, json=bad)
    assert r.status_code == 400 and r.json()["error"]["code"] == "INVALID_RULE_CONFIG"
    assert stale_rule(client)["params"] == {"max_age_days": 90}
    assert any(e["action"] == "config_change" and e["outcome"] == "rejected" for e in audit_events(client))


@pytest.mark.parametrize("bad", [
    {"enabled": "yes", "params": {}, "confirm": True},                       # not a real boolean
    {"enabled": True, "params": {}, "confirm": True, "updated_by": "eve"},   # unknown field
    {"params": {}, "confirm": True},                                         # missing field
])
def test_malformed_body_is_refused(client, validator, bad):
    h = login(client, "admin")
    r = client.put(STALE, headers=h, json=bad)
    assert r.status_code == 400 and r.json()["error"]["code"] == "INVALID_REQUEST"


def test_fails_closed_when_validator_is_not_available(client, monkeypatch):
    def not_written(rule_id, params):
        raise NotImplementedError
    monkeypatch.setattr(engine, "validate_params", not_written)
    h = login(client, "admin")
    assert client.put(STALE, headers=h, json=GOOD).status_code == 503
    assert stale_rule(client)["params"] == {"max_age_days": 90}


@needs_engine
def test_real_validator_rejects_bad_values(client):
    h = login(client, "admin")
    r = client.put(STALE, headers=h, json={"enabled": True, "params": {"max_age_days": 0}, "confirm": True})
    assert r.json()["error"]["code"] == "INVALID_RULE_CONFIG"


# ---------------------------------------------------------------- GET /audit, /audit/verify
def test_audit_log_is_newest_first(client):
    login(client, "analyst")
    events = audit_events(client)
    seqs = [e["seq"] for e in events]
    assert len(seqs) >= 2 and seqs == sorted(seqs, reverse=True)


@pytest.mark.parametrize("limit,status", [(0, 400), (1001, 400), (-1, 400), ("abc", 400), (1, 200), (1000, 200)])
def test_audit_limit_bounds(client, limit, status):
    login(client, "admin")
    assert client.get(f"/api/admin/audit?limit={limit}").status_code == status


def test_audit_limit_is_respected(client):
    for _ in range(3):
        login(client, "analyst")
    login(client, "admin")
    assert len(client.get("/api/admin/audit?limit=2").json()) == 2


def test_verify_reports_valid_chain(client):
    login(client, "analyst")
    login(client, "admin")
    assert client.get("/api/admin/audit/verify").json() == {"valid": True, "broken_at_seq": None}


def test_verify_detects_tampering(client, conn):
    login(client, "analyst")
    login(client, "admin")
    conn.execute("DROP TRIGGER audit_no_update")
    conn.execute("UPDATE audit_events SET outcome = 'tampered' WHERE seq = 1")
    conn.commit()
    assert client.get("/api/admin/audit/verify").json() == {"valid": False, "broken_at_seq": 1}
