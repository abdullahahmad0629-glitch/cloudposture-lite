"""Admin only: GET/PUT /api/admin/rules, GET /api/admin/audit, GET /api/admin/audit/verify.  OWNER: Dawood"""
from fastapi import APIRouter

router = APIRouter(prefix="/api/admin", tags=["admin"])


@router.get("/rules")
def list_rules():
    # TODO(Dawood): admin only; rule metadata + current enabled/params
    raise NotImplementedError


@router.put("/rules/{rule_id}")
def update_rule(rule_id: str):
    # TODO(Dawood): body {enabled, params, confirm}; validate with engine.validate_params (Saad);
    # audit before/after so the change is traceable
    raise NotImplementedError


@router.get("/audit")
def list_audit(limit: int = 100):
    # TODO(Dawood): newest first, limit 1..1000
    raise NotImplementedError


@router.get("/audit/verify")
def verify_audit():
    # TODO(Dawood): return audit.verify_chain(conn)
    raise NotImplementedError
