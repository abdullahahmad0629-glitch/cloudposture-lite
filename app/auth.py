"""Login, sessions, CSRF, roles, rate limiting.  OWNER: Husnain

Checklist from the spec:
[ ] password hashing (hashlib.scrypt or bcrypt), never store plain passwords
[ ] session cookie: HttpOnly, SameSite=Strict, expires after config.SESSION_TTL_MINUTES
[ ] CSRF token checked on every POST/PUT/PATCH/DELETE
[ ] require_roles(...) dependency: the SERVER decides, not the page
[ ] rate limit login attempts
[ ] same error message for wrong username and wrong password
"""


def hash_password(password: str) -> str:
    raise NotImplementedError("TODO(Husnain)")


def verify_password(password: str, stored: str) -> bool:
    raise NotImplementedError("TODO(Husnain)")


def require_roles(*roles: str):
    raise NotImplementedError("TODO(Husnain)")
