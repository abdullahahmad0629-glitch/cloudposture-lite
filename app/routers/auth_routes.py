"""POST /api/auth/login, POST /api/auth/logout, GET /api/auth/me.  OWNER: Dawood"""
from fastapi import APIRouter

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login")
def login():
    # TODO(Dawood): body {username, password}; rate limit; verify hash; same error for
    # wrong user / wrong password; create session; set HttpOnly cookie; return csrf_token; audit
    raise NotImplementedError


@router.post("/logout")
def logout():
    # TODO(Dawood): delete session, clear cookie, audit
    raise NotImplementedError


@router.get("/me")
def me():
    # TODO(Dawood): return {username, role, csrf_token} for the signed-in user
    raise NotImplementedError
