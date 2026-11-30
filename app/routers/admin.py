"""Admin only: GET/PUT /api/admin/rules, GET /api/admin/audit, GET /api/admin/audit/verify.  OWNER: Abdullah

Every endpoint here requires the admin role, checked on the server by require_roles("admin").
A non-admin gets a generic 403 and the attempt is written to the audit log (auth.py does that).
"""
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, StrictBool

from .. import audit, engine, repository
from .. auth import require_roles
from .. db import get_db
from .. errors import ApiError

router = APIRouter(prefix="/api/admin", tags=["admin"])

# Display metadata for each rule, as agreed in CONTRACTS.md section 3.
RULE_INFO = {
    "PUBLIC_STORAGE":      {"title": "Storage bucket is publicly accessible", "severity": "critical", "test": "T1"},
    "OPEN_INGRESS":        {"title": "Admin port open to the internet",       "severity": "high",     "test": "T2"},
    "UNENCRYPTED_STORAGE": {"title": "Storage is not encrypted at rest",      "severity": "medium",   "test": "T3"},
    "STALE_ACCESS_KEY":    {"title": "Access key not rotated",                "severity": "high",     "test": "T4"},
    "LOGGING_DISABLED":    {"title": "Activity logging is off",               "severity": "medium",   "test": "T5"},
}

admin_only = require_roles("admin")


def _log(conn, **kw) -> None:
    try:
        audit.record(conn, **kw)
    except NotImplementedError:   # until the audit-log PR is merged
        pass


class RuleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: StrictBool
    params: dict
    confirm: StrictBool = False


@router.get("/rules")
def list_rules(user=Depends(admin_only), conn=Depends(get_db)):
    config = repository.get_rule_config(conn)
    return [{"rule_id": rule_id, **RULE_INFO.get(rule_id, {}), **cfg} for rule_id, cfg in config.items()]


@router.put("/rules/{rule_id}")
def update_rule(rule_id: str, body: RuleUpdate, user=Depends(admin_only), conn=Depends(get_db)):
    who = dict(actor=user["username"], role=user["role"], action="config_change", target=rule_id)

    config = repository.get_rule_config(conn)
    if rule_id not in config:
        _log(conn, **who, outcome="rejected", details={"reason": "NOT_FOUND"})
        raise ApiError(404, "NOT_FOUND", "Rule not found.")

    # Changing how rules behave is a high-impact action: require explicit confirmation.
    if not body.confirm:
        _log(conn, **who, outcome="rejected", details={"reason": "CONFIRMATION_REQUIRED"})
        raise ApiError(400, "CONFIRMATION_REQUIRED", "Please confirm the rule change.")

    # The engine decides what a valid value is (e.g. max_age_days 1..3650), not the browser.
    try:
        params = engine.validate_params(rule_id, body.params)
    except ValueError as e:
        _log(conn, **who, outcome="rejected", details={"reason": "INVALID_RULE_CONFIG", "error": str(e)})
        raise ApiError(400, "INVALID_RULE_CONFIG", str(e)) from None
    except NotImplementedError:
        # Fail closed: never store settings that nothing has validated.
        _log(conn, **who, outcome="rejected", details={"reason": "VALIDATION_UNAVAILABLE"})
        raise ApiError(503, "INTERNAL_ERROR", "Rule validation is not available yet.") from None

    before = config[rule_id]
    repository.update_rule_config(conn, rule_id, body.enabled, params, user["username"])
    after = {"enabled": body.enabled, "params": params}

    # Old and new values are both logged, so the change is traceable.
    _log(conn, **who, outcome="success", details={"before": before, "after": after})
    return {"rule_id": rule_id, **RULE_INFO.get(rule_id, {}), **after}


@router.get("/audit")
def list_audit(limit: int = Query(default=100, ge=1, le=1000), user=Depends(admin_only), conn=Depends(get_db)):
    return repository.list_audit(conn, limit)


@router.get("/audit/verify")
def verify_audit(user=Depends(admin_only), conn=Depends(get_db)):
    return audit.verify_chain(conn)
