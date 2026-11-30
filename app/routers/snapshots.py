import hashlib
import json
import sqlite3

from fastapi import APIRouter, Depends, File, UploadFile
from pydantic import ValidationError

from .. import audit, repository
from ..auth import require_roles, rate_limit
from ..config import MAX_UPLOAD_BYTES, UPLOADS_PER_MINUTE
from ..db import get_db
from ..engine import Snapshot, build_inventory
from ..errors import ApiError


router = APIRouter(
    prefix="/api/snapshots",
    tags=["snapshots"],
)


def _log(conn, user, outcome, target=None, details=None):
    try:
        audit.record(
            conn,
            actor=user["username"],
            role=user["role"],
            action="snapshot_import",
            outcome=outcome,
            target=target,
            details=details,
        )
    except NotImplementedError:
        # Temporary until Abdullah implements audit logging.
        pass


def _describe_errors(exc: ValidationError, limit: int = 5) -> str:
    """List which fields failed: location and error type only.

    Never includes the submitted value (errors.py: no user input in messages).
    """
    parts = []
    for err in exc.errors()[:limit]:
        loc = ".".join(str(part) for part in err["loc"]) or "snapshot"
        parts.append(f"{loc} ({err['type']})")
    more = len(exc.errors()) - limit
    if more > 0:
        parts.append(f"and {more} more")
    return "; ".join(parts) + "."


@router.post("", status_code=201)
async def import_snapshot(
    file: UploadFile = File(...),
    user=Depends(require_roles("admin", "analyst")),
    conn=Depends(get_db),
):
    try:
        # Rate limiting
        rate_limit(
            f"upload:{user['id']}",
            UPLOADS_PER_MINUTE,
            60,
        )

        # File extension validation
        if not (file.filename or "").lower().endswith(".json"):
            raise ApiError(
                415,
                "UNSUPPORTED_FILE_TYPE",
                "Only JSON files are allowed.",
            )

        # File size validation
        raw = await file.read(MAX_UPLOAD_BYTES + 1)

        if len(raw) > MAX_UPLOAD_BYTES:
            raise ApiError(
                413,
                "FILE_TOO_LARGE",
                "Snapshot exceeds the maximum upload size.",
            )

        # Parse JSON
        try:
            data = json.loads(raw)
        except (ValueError, UnicodeError, RecursionError):
            raise ApiError(
                400,
                "MALFORMED_JSON",
                "Invalid JSON file.",
            )

        # Validate snapshot schema
        try:
            snapshot = Snapshot.model_validate(data)
        except ValidationError as exc:
            raise ApiError(
                400,
                "INVALID_SNAPSHOT",
                "Snapshot does not match the required schema: "
                + _describe_errors(exc),
            )

        # Duplicate detection on the canonical form, so the same snapshot
        # with different whitespace or key order is still caught.
        canonical = json.dumps(
            snapshot.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
        )
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

        if repository.find_snapshot_by_hash(conn, digest):
            raise ApiError(
                409,
                "DUPLICATE_SNAPSHOT",
                "This snapshot has already been imported.",
            )

        # Build sanitized inventory
        assets = build_inventory(snapshot)

        # Store snapshot and assets
        try:
            snapshot_id = repository.create_snapshot(
                conn,
                account=snapshot.account,
                captured_at=snapshot.captured_at.isoformat(),
                sha256=digest,
                assets=assets,
                uploaded_by=user["username"],
            )
        except sqlite3.IntegrityError:
            if repository.find_snapshot_by_hash(conn, digest):
                raise ApiError(
                    409,
                    "DUPLICATE_SNAPSHOT",
                    "This snapshot has already been imported.",
                )
            raise

        # Record successful import
        _log(
            conn,
            user,
            outcome="success",
            target=snapshot_id,
            details={"asset_count": len(assets)},
        )

        return repository.get_snapshot(conn, snapshot_id)

    except ApiError as exc:
        _log(
            conn,
            user,
            outcome="failure",
            details={"reason": exc.code},
        )
        raise

    except Exception:
        _log(
            conn,
            user,
            outcome="failure",
            details={"reason": "INTERNAL_ERROR"},
        )
        raise ApiError(
            500,
            "INTERNAL_ERROR",
            "Snapshot import failed.",
        )

    finally:
        await file.close()


@router.get("")
def list_snapshots(
    user=Depends(require_roles()),
    conn=Depends(get_db),
):
    return repository.list_snapshots(conn)


@router.get("/{snapshot_id}/assets")
def get_assets(
    snapshot_id: str,
    user=Depends(require_roles()),
    conn=Depends(get_db),
):
    if repository.get_snapshot(conn, snapshot_id) is None:
        raise ApiError(
            404,
            "NOT_FOUND",
            "Snapshot not found.",
        )

    return repository.get_assets(conn, snapshot_id)