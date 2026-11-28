"""Append-only audit log.  OWNER: Abdullah   (event format: CONTRACTS.md section 6)

Idea: hash chain. Each event stores hash = sha256(prev_hash + event JSON), so editing an
old row is detectable. Redact anything that looks like a password/secret/token.
"""


def record(conn, *, actor: str, role: str, action: str, outcome: str, target=None, details=None) -> None:
    raise NotImplementedError("TODO(Abdullah)")


def verify_chain(conn) -> dict:
    raise NotImplementedError("TODO(Abdullah): return {'valid': bool, 'broken_at_seq': int | None}")
