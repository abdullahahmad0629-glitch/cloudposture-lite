"""Central settings. Change limits here, not scattered through the code."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

ENGINE_VERSION = "1.0.0"  # bump when rules or scoring change; stored with every scan

MAX_UPLOAD_BYTES = 1_000_000          # 1 MB
SESSION_TTL_MINUTES = 30
LOGIN_MAX_ATTEMPTS = 5                # per username+IP ...
LOGIN_WINDOW_SECONDS = 60             # ... per minute
UPLOADS_PER_MINUTE = 10               # per user

COOKIE_NAME = "cpl_session"
# Local demo runs on http://, so Secure cookies are off by default. Set to 1 behind HTTPS.
COOKIE_SECURE = os.environ.get("CPL_COOKIE_SECURE", "0") == "1"


def db_path() -> Path:
    """Read at call time so tests can point each run at a temporary database."""
    return Path(os.environ.get("CPL_DB_PATH", BASE_DIR / "data" / "cloudposture.db"))
