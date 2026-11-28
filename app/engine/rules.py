"""FR-3 Rule engine.  OWNER: Saad

One check function per rule. Each returns a list of hits:
    {"reason": "...", "evidence": {"field": ..., "actual": ..., "expected": ...}}
Rule IDs, severities and default params are fixed in CONTRACTS.md section 3.
Use the snapshot's captured_at as "today" so results are reproducible.
"""
from datetime import date


def check_public_storage(asset: dict, params: dict, as_of: date) -> list[dict]:   # T1
    raise NotImplementedError("TODO(Saad)")


def check_open_ingress(asset: dict, params: dict, as_of: date) -> list[dict]:     # T2
    raise NotImplementedError("TODO(Saad)")


def check_unencrypted(asset: dict, params: dict, as_of: date) -> list[dict]:      # T3
    raise NotImplementedError("TODO(Saad)")


def check_stale_key(asset: dict, params: dict, as_of: date) -> list[dict]:        # T4
    raise NotImplementedError("TODO(Saad)")


def check_logging(asset: dict, params: dict, as_of: date) -> list[dict]:          # T5
    raise NotImplementedError("TODO(Saad)")


def default_rule_config() -> dict:
    """{rule_id: {"enabled": True, "params": {...}}} - used to seed the rule_config table."""
    raise NotImplementedError("TODO(Saad)")


def validate_params(rule_id: str, params: dict) -> dict:
    """Check admin-supplied params; raise ValueError with a clear message if invalid."""
    raise NotImplementedError("TODO(Saad)")
