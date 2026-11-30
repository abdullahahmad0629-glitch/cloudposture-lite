"""Create admin / analyst / viewer demo accounts.   OWNER: Abdullah

    python scripts/seed_users.py            create any of the three accounts that don't exist yet
    python scripts/seed_users.py --reset    give all three accounts NEW random passwords

Passwords are random (secrets.token_urlsafe), printed once, and saved to
data/dev_credentials.txt, which .gitignore keeps out of git. Never commit that file.
Only the scrypt hash is stored in the database. Each creation is written to the audit log.
"""
import argparse
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))   # so "import app" works

from app import audit, auth, repository  # noqa: E402
from app.config import db_path  # noqa: E402
from app.db import connect, init_db  # noqa: E402

ACCOUNTS = [("admin", "admin"), ("analyst", "analyst"), ("viewer", "viewer")]


def _log(conn, **kw) -> None:
    try:
        audit.record(conn, **kw)
    except NotImplementedError:
        pass


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Create the demo accounts.")
    parser.add_argument("--reset", action="store_true", help="give existing accounts new random passwords")
    args = parser.parse_args(argv)

    init_db()
    conn = connect()
    issued = []
    try:
        for username, role in ACCOUNTS:
            existing = repository.get_user_by_username(conn, username)
            password = secrets.token_urlsafe(12)          # ~96 bits of randomness
            if existing is None:
                repository.create_user(conn, username, auth.hash_password(password), role)
                _log(conn, actor="system", role="system", action="user_created", outcome="success",
                     target=username, details={"role": role})
            elif args.reset:
                conn.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                             (auth.hash_password(password), existing["id"]))
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (existing["id"],))   # log out old sessions
                _log(conn, actor="system", role="system", action="password_reset", outcome="success",
                     target=username)
            else:
                print(f"skip: {username} already exists (use --reset for a new password)")
                continue
            issued.append((username, role, password))
        conn.commit()
    finally:
        conn.close()

    if not issued:
        return 0

    # Saved next to the database it belongs to (data/ by default), never anywhere git tracks.
    CREDENTIALS_FILE = db_path().parent / "dev_credentials.txt"
    CREDENTIALS_FILE.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with CREDENTIALS_FILE.open("a", encoding="utf-8") as f:
        for username, role, password in issued:
            f.write(f"{stamp}\t{username}\t{role}\t{password}\n")

    print(f"Saved to {CREDENTIALS_FILE} (git-ignored, do not commit or share).")
    for username, role, password in issued:
        print(f"  {username:8} {role:8} {password}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
