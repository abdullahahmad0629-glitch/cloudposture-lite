"""POST /api/auth/login, POST /api/auth/logout, GET /api/auth/me.  OWNER: Husnain"""
from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field, StrictStr

from .. import audit, repository
from ..auth import (DUMMY_HASH, create_session, end_session, rate_limit, require_roles,
                    verify_password)
from ..config import COOKIE_NAME, COOKIE_SECURE, LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_SECONDS, SESSION_TTL_MINUTES
from ..db import get_db
from ..errors import ApiError

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: StrictStr = Field(min_length=1, max_length=64)
    password: StrictStr = Field(min_length=1, max_length=256)


def _log(conn, **kw) -> None:
    try:
        audit.record(conn, **kw)
    except NotImplementedError:   # Abdullah's audit.record is not written yet
        pass


@router.post("/login")
def login(body: LoginBody, request: Request, response: Response, conn=Depends(get_db)):
    ip = request.client.host if request.client else "unknown"
    try:
        rate_limit(f"login:{body.username.lower()}:{ip}", LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_SECONDS)
    except ApiError:
        _log(conn, actor=body.username[:64], role="none", action="login", outcome="rate_limited")
        raise

    user = repository.get_user_by_username(conn, body.username)
    # Always run one hash check, even for unknown users, so timing does not reveal which names exist.
    ok = verify_password(body.password, user["password_hash"] if user else DUMMY_HASH)
    if user is None or not ok:
        _log(conn, actor=body.username[:64], role="none", action="login", outcome="failure")
        raise ApiError(401, "INVALID_CREDENTIALS", "Invalid username or password.")

    token, csrf = create_session(conn, user["id"])
    response.set_cookie(COOKIE_NAME, token, max_age=SESSION_TTL_MINUTES * 60, httponly=True,
                        samesite="strict", secure=COOKIE_SECURE, path="/")
    _log(conn, actor=user["username"], role=user["role"], action="login", outcome="success")
    return {"username": user["username"], "role": user["role"], "csrf_token": csrf}


@router.post("/logout")
def logout(request: Request, response: Response, user=Depends(require_roles()), conn=Depends(get_db)):
    end_session(conn, request.cookies.get(COOKIE_NAME, ""))
    response.delete_cookie(COOKIE_NAME, path="/")
    _log(conn, actor=user["username"], role=user["role"], action="logout", outcome="success")
    return {"ok": True}


@router.get("/me")
def me(user=Depends(require_roles())):
    return {"username": user["username"], "role": user["role"], "csrf_token": user["csrf_token"]}