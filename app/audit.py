"""Append-only audit log.  OWNER: Abdullah   (event format: CONTRACTS.md section 6)

Idea: hash chain. Each event stores hash = sha256(prev_hash + event JSON), so editing an
old row is detectable. Redact anything that looks like a password/secret/token.
"""

import hashlib
import json
from datetime import datetime, timezone

GENESIS = "0" * 64          # the "previous hash" for the very first row
SENSITIVE = ("password", "secret", "token", "cookie", "csrf", "session")

def redact(value):
    # Returns a redacted COPY, so the caller's dict is never changed.
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            # substring + lowercase, so "csrf_token" and "Password" are caught too
            if any(word in str(k).lower() for word in SENSITIVE):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact(v)
        return out

    if isinstance(value, list):
        return [redact(item) for item in value]

    return value

"""
ensures that json key order is reproducible
"""
def canonical(event : dict) -> str:
    return json.dumps(event, sort_keys=True,
                       separators=(",", ":"), default=str)


def compute_hash(prev_hash, event):
    return hashlib.sha256((prev_hash + canonical(event)).encode("utf-8")).hexdigest()

def record(conn, *, actor: str, role: str, action: str, outcome: str, target=None, details=None) -> None:
    ts = datetime.now(timezone.utc).isoformat(timespec= "seconds")
    actor = str(actor)[:64]
    row = conn.execute("SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
    prev_hash = row["hash"] if row else GENESIS

    # The event is what gets hashed: it must NOT contain prev_hash or hash itself.
    event = {
        "ts": ts,
        "actor": actor,
        "role": role,
        "action": action,
        "target": target,
        "outcome": outcome,
        "details": redact(details or {}),
    }
    details_json = json.dumps(event["details"], sort_keys=True, default=str)
    curr_hash = compute_hash(prev_hash, event)

    conn.execute("INSERT INTO audit_events (ts, actor, role, action, target, outcome, details_json, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 (event["ts"], event["actor"], event["role"], event["action"], event["target"], event["outcome"], details_json, prev_hash, curr_hash))



def verify_chain(conn) -> dict:
    prev = GENESIS
    rows = conn.execute("SELECT * FROM audit_events ORDER BY seq")
    for row in rows:
        event =  {
            "ts": row["ts"],
            "actor": row["actor"],
            "role": row["role"],
            "action": row["action"],
            "target":  row["target"],
            "outcome": row["outcome"],
            "details": json.loads(row["details_json"]) if row["details_json"] else {}
        }
        if row["prev_hash"] != prev:
            return {"valid": False, "broken_at_seq": row["seq"]}
    
        if compute_hash(prev, event) != row["hash"]:
            return {"valid": False, "broken_at_seq": row["seq"]}
    
        prev = row["hash"]
    return {"valid": True, "broken_at_seq": None}
