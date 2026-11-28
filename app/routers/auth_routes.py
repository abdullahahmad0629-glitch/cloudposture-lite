"""POST /api/auth/login, POST /api/auth/logout, GET /api/auth/me.  OWNER: Husnain"""
from fastapi import APIRouter

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login")
def login():
    # TODO(Husnain): body {username, password}; rate limit; verify hash; same error for
    # wrong user / wrong password; create session; set HttpOnly cookie; return csrf_token; audit
    raise NotImplementedError


@router.post("/logout")
def logout():
    # TODO(Husnain): delete session, clear cookie, audit
    raise NotImplementedError


@router.get("/me")
def me():
    # TODO(Husnain): return {username, role, csrf_token} for the signed-in user
    raise NotImplementedError
