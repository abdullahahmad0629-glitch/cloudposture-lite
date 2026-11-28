"""FR-1/FR-2: POST /api/snapshots, GET /api/snapshots, GET /api/snapshots/{id}/assets.  OWNER: Saad

Upload checks (server side): .json only, max config.MAX_UPLOAD_BYTES, valid JSON,
valid Snapshot schema, duplicate detection (sha256). Every outcome goes to the audit log.
"""
from fastapi import APIRouter

router = APIRouter(prefix="/api/snapshots", tags=["snapshots"])


@router.post("", status_code=201)
async def import_snapshot():
    # TODO(Saad): roles admin/analyst; check type + size; json.loads; Snapshot.model_validate
    # (your schema); duplicate -> 409; build_inventory; store via Husnain's repository functions;
    # audit every outcome (Abdullah's audit.record); use Husnain's require_roles for the role check
    raise NotImplementedError


@router.get("")
def list_snapshots():
    # TODO(Saad): any signed-in role
    raise NotImplementedError


@router.get("/{snapshot_id}/assets")
def get_assets(snapshot_id: str):
    # TODO(Saad): any signed-in role; 404 NOT_FOUND if the snapshot doesn't exist
    raise NotImplementedError
