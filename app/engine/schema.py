"""FR-1 input validation: the shape of a snapshot JSON file.  OWNER: Saad

Write Pydantic models for the format in docs/CONTRACTS.md (section 1).
Tips:
- model_config = ConfigDict(extra="forbid")  -> unknown fields (e.g. a secret key) get rejected
- use StrictBool / StrictInt so "true" or "22" as strings are rejected
- validate CIDR ranges with ipaddress.ip_network
- reject: empty snapshot, captured_at in the future, duplicate IDs
"""
from pydantic import BaseModel, ConfigDict


class Snapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # TODO(Saad): fields - account, captured_at, s3_buckets, security_groups, volumes,
    #          databases, iam_users, cloudtrail (see CONTRACTS.md section 1)
