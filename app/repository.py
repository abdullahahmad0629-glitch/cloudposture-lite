"""All SQL lives here (layer 4).  OWNER: Husnain

Rule: ALWAYS use ? placeholders. Never put user input into SQL with f-strings.
IDs are generated here on the server (e.g. uuid.uuid4().hex), never by the client.
"""


def create_user(conn, username: str, password_hash: str, role: str) -> str:
    raise NotImplementedError("TODO(Husnain)")


def get_user_by_username(conn, username: str):
    raise NotImplementedError("TODO(Husnain)")


def find_snapshot_by_hash(conn, sha256: str):
    raise NotImplementedError("TODO(Husnain)")


def create_snapshot(conn, *, account: str, captured_at: str, sha256: str, assets: list[dict], uploaded_by: str) -> str:
    raise NotImplementedError("TODO(Husnain)")


def list_snapshots(conn) -> list[dict]:
    raise NotImplementedError("TODO(Husnain)")


def get_snapshot(conn, snapshot_id: str):
    raise NotImplementedError("TODO(Husnain)")


def get_assets(conn, snapshot_id: str) -> list[dict]:
    raise NotImplementedError("TODO(Husnain)")


def get_rule_config(conn) -> dict:
    raise NotImplementedError("TODO(Husnain)")


def update_rule_config(conn, rule_id: str, enabled: bool, params: dict, updated_by: str) -> None:
    raise NotImplementedError("TODO(Husnain)")


def create_scan(conn, *, snapshot_id: str, engine_version: str, rule_config: dict,
                findings: list[dict], duration_ms: float, created_by: str) -> str:
    raise NotImplementedError("TODO(Husnain)")


def list_scans(conn, snapshot_id: str | None = None) -> list[dict]:
    raise NotImplementedError("TODO(Husnain)")


def list_findings(conn, scan_id: str, *, severity=None, status=None) -> list[dict]:
    raise NotImplementedError("TODO(Husnain)")


def update_finding_status(conn, finding_id: str, status: str, note: str | None, by: str) -> None:
    raise NotImplementedError("TODO(Husnain)")


def list_audit(conn, limit: int = 100) -> list[dict]:
    raise NotImplementedError("TODO(Husnain)")
