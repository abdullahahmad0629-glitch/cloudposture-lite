# Team contracts (draft — agree in the first hour, then freeze)

These are the shapes that pass *between* people's code. Change one only after telling the whole team.

## 1. Snapshot input (Saad validates)
See `fixtures/clean.json` for a full example.
```
account, captured_at (YYYY-MM-DD)
s3_buckets[]:      name, public_access (bool), encrypted (bool)
security_groups[]: id, name?, inbound[]: protocol (tcp|udp|all), from_port, to_port, source (CIDR)
volumes[]:         id, encrypted
databases[]:       id, engine, encrypted
iam_users[]:       name, access_keys[]: id (AKIA...), created (date), active (bool)
cloudtrail[]:      name, is_logging, multi_region
```
Limits: `.json` only, max 1 MB, unknown fields rejected.

## 2. Asset (Saad produces, Husnain stores, Dawood displays)
`{"asset_id": "s3:customer-exports", "type": "s3_bucket", "name": "customer-exports", "attrs": {...}}`
Asset ID prefixes: `account:`, `s3:`, `sg:`, `volume:`, `db:`, `iam:`, `trail:` (they must match `fixtures/expected.json`).

## 3. Rules
| Rule ID | Test | Severity | Params |
|---|---|---|---|
| PUBLIC_STORAGE | T1 | critical | — |
| OPEN_INGRESS | T2 | high | `sensitive_ports: [22, 3389]` |
| UNENCRYPTED_STORAGE | T3 | medium | — |
| STALE_ACCESS_KEY | T4 | high | `max_age_days: 90` |
| LOGGING_DISABLED | T5 | medium | — |

## 4. Finding (Saad produces, Husnain stores, Dawood displays)
```
rule_id, rule_version, rule_title, asset_id, severity, risk_score, score_reason,
reason, evidence {field, actual, expected}, recommendation,
status (open|exception|remediated), status_note
```

## 5. Database tables
Listed in `app/db.py`.

## 6. Audit event (Abdullah)
`seq, ts, actor, role, action, target, outcome, details (redacted), prev_hash, hash`
Actions: login, logout, snapshot_import, scan, finding_status_change, export, config_change, access_check.

## 7. API (owners in README, Dawood calls)
| Method | Path | Roles |
|---|---|---|
| POST | /api/auth/login, /api/auth/logout | anyone / signed in |
| GET | /api/auth/me | signed in |
| POST | /api/snapshots (multipart field `file`) → 201 with the snapshot record `{id, account, captured_at, sha256, asset_count, uploaded_by, uploaded_at}` | admin, analyst |
| GET | /api/snapshots, /api/snapshots/{id}/assets | all |
| POST | /api/snapshots/{id}/scan → 201 `{id, snapshot_id, engine_version, finding_count, duration_ms, summary}` | admin, analyst |
| GET | /api/scans, /api/scans/{id}/findings?severity=&status= | all |
| PATCH | /api/findings/{id} `{status, note, confirm}` | admin, analyst |
| GET | /api/scans/{id}/export | admin, analyst |
| GET/PUT | /api/admin/rules, /api/admin/rules/{rule_id} | admin |
| GET | /api/admin/audit, /api/admin/audit/verify | admin |

## 8. Errors
Always `{"error": {"code": "...", "message": "..."}}`, never a stack trace.
Codes: AUTH_REQUIRED, SESSION_EXPIRED, FORBIDDEN, CSRF_FAILED, INVALID_CREDENTIALS, RATE_LIMITED,
UNSUPPORTED_FILE_TYPE, FILE_TOO_LARGE, MALFORMED_JSON, INVALID_SNAPSHOT, DUPLICATE_SNAPSHOT,
NOT_FOUND, NOTE_REQUIRED, CONFIRMATION_REQUIRED, INVALID_RULE_CONFIG, INTERNAL_ERROR.
