"""FR-2 Asset inventory.  OWNER: Saad

Turn a validated Snapshot into a flat list of assets (format: CONTRACTS.md section 2).
Remember: mask access key IDs here (AKIA****XYZ1) so the full ID is never stored.
"""
from .schema import Snapshot


def build_inventory(snapshot: Snapshot) -> list[dict]:
    raise NotImplementedError("TODO(Saad)")
