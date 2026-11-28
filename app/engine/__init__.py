"""Security engine (layer 3). Pure functions only: no web code, no database.  OWNER: Saad

The API calls just these:
    snapshot = Snapshot.model_validate(data)   # FR-1
    assets   = build_inventory(snapshot)       # FR-2
    findings = analyze(assets, config, as_of)  # FR-3 + FR-4  (finding format: CONTRACTS.md section 4)
"""
from datetime import date

from .inventory import build_inventory
from .rules import default_rule_config, validate_params
from .schema import Snapshot


def analyze(assets: list[dict], rule_config: dict, as_of: date) -> list[dict]:
    raise NotImplementedError("TODO(Saad): run enabled rules on matching assets, score, sort")
