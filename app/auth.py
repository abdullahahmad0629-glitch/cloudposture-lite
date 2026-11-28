"""Login, sessions, CSRF, roles, rate limiting.  OWNER: Husnain

Checklist from the spec:
[x] password hashing (hashlib.scrypt), never store plain passwords
[x] session cookie: HttpOnly, SameSite=Strict, expires after config.SESSION_TTL_MINUTES
[x] CSRF token checked on every POST/PUT/PATCH/DELETE
[x] require_roles(...) dependency: the SERVER decides, not the page
[x] rate limit login attempts
[x] same error message for wrong username and wrong password

How other people use this:
    user = Depends(require_roles("admin", "analyst"))   # only these roles
    user = Depends(require_roles())                     # any signed-in user (incl. viewer)
user is a dict: {id, username, role, csrf_token, token_hash}.
"""
import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from fastapi import Depends, Request

from . import audit, repository
from .config import COOKIE_NAME, SESSION_TTL_MINUTES
from .db import get_db
from .errors import ApiError

# ---------------------------------------------------------------- passwords (scrypt)
_N, _R, _P = 2 ** 14, 8, 1
_SALT_BYTES, _KEY_BYTES = 16, 32


def hash_password(password: str) -> str:
    """Returns 'scrypt$N$r$p$salt_hex$hash_hex'. A fresh random salt is used every time."""
    salt = secrets.token_bytes(_SALT_BYTES)
    key = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_N, r=_R, p=_P, dklen=_KEY_BYTES)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${key.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Constant-time check. Returns False (never raises) for a malformed stored hash."""
    try:
        scheme, n, r, p, salt_hex, key_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = bytes.fromhex(key_hex)
        key = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex),
                             n=int(n), r=int(r), p=int(p), dklen=len(expected))
        return hmac.compare_digest(key, expected)
    except (ValueError, TypeError):
        return False


# Used when the username does not exist, so "unknown user" takes as long as "wrong password".
DUMMY_HASH = hash_password("not-a-real-password")


# ---------------------------------------------------------------- rate limiting (in memory)
_attempts: dict[str, deque] = defaultdict(deque)
_lock = threading.Lock()


def rate_limit(key: str, max_attempts: int, window_seconds: int) -> None:
    """Allow at most max_attempts per window for this key, else raise 429 RATE_LIMITED.
    Also usable for uploads: rate_limit(f"upload:{user['id']}", UPLOADS_PER_MINUTE, 60).
    Counters live in memory, so they reset when the server restarts."""
    now = time.monotonic()
    with _lock:
        q = _attempts[key]
        while q and now - q[0] >= window_seconds:
            q.popleft()
        if len(q) >= max_attempts:
            retry = max(1, int(window_seconds - (now - q[0])))
            raise ApiError(429, "RATE_LIMITED", "Too many attempts. Please wait and try again.",
                           headers={"Retry-After": str(retry)})
        q.append(now)


def reset_rate_limits() -> None:
    """For tests."""
    with _lock:
        _attempts.clear()

        
# ---------------------------------------------------------------- sessions
def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(conn, user_id: str) -> tuple[str, str]:
    """Returns (session_token, csrf_token). Only the hash of the session token is stored."""
    repository.delete_expired_sessions(conn, datetime.now(timezone.utc).isoformat())
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(minutes=SESSION_TTL_MINUTES)).isoformat()
    repository.create_session(conn, _hash_token(token), user_id, csrf, expires)
    return token, csrf


def end_session(conn, token: str) -> None:
    repository.delete_session(conn, _hash_token(token))

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _deny(conn, request: Request, user, status: int, code: str, message: str):
    """Log the denied attempt (no record contents), then raise the generic error."""
    try:
        audit.record(conn, actor=user["username"] if user else "anonymous",
                     role=user["role"] if user else "none", action="access_check",
                     outcome="denied", target=f"{request.method} {request.url.path}",
                     details={"reason": code})
    except NotImplementedError:   # Abdullah's audit.record is not written yet
        pass
    raise ApiError(status, code, message)


def _authenticate(request: Request, conn) -> dict:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        _deny(conn, request, None, 401, "AUTH_REQUIRED", "Please sign in.")
    session = repository.get_session(conn, _hash_token(token))
    if session is None:
        _deny(conn, request, None, 401, "AUTH_REQUIRED", "Please sign in.")
    if datetime.fromisoformat(session["expires_at"]) <= datetime.now(timezone.utc):
        repository.delete_session(conn, session["token_hash"])
        _deny(conn, request, None, 401, "SESSION_EXPIRED", "Your session has expired. Please sign in again.")
    user = {"id": session["user_id"], "username": session["username"], "role": session["role"],
            "csrf_token": session["csrf_token"], "token_hash": session["token_hash"]}
    if request.method in UNSAFE_METHODS:
        sent = request.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(sent.encode("utf-8"), user["csrf_token"].encode("utf-8")):
            _deny(conn, request, user, 403, "CSRF_FAILED", "Request could not be verified.")
    return user


def require_roles(*roles: str):
    """FastAPI dependency. The server checks the session, CSRF token and role on every call.
    No roles given = any signed-in user."""
    def dependency(request: Request, conn=Depends(get_db)) -> dict:
        user = _authenticate(request, conn)
        if roles and user["role"] not in roles:
            _deny(conn, request, user, 403, "FORBIDDEN", "You do not have permission to do this.")
        return user
    return dependency