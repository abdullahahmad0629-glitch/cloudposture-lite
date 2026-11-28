# Threat model  (OWNER: Abdullah)

CloudPosture Lite runs on one laptop and audits synthetic AWS-style JSON snapshots. Every threat below is mapped to the mitigation in the code and to the automated test that proves it (`tests/<file>::<test>`). Tests marked *(pending engine)* switch on automatically once Saad's engine and upload endpoint are merged.

## Assets we protect
| Asset | Why it matters |
|---|---|
| User credentials | Taking over the admin account lets someone silence rules or read every result |
| Session tokens | A stolen token is as good as a password until it expires |
| Snapshot contents and findings | They describe weaknesses in an organisation's infrastructure |
| Rule configuration | Changing a threshold can hide real problems |
| Audit log integrity | It is how we prove who did what; it must not be quietly edited |

## Data-flow diagram and trust boundaries

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted"]
        U[User's browser]
        F[(Snapshot JSON file)]
    end
    subgraph Server["Local server (trusted)"]
        API["API layer<br/>login, sessions, CSRF,<br/>roles, rate limits, safe errors"]
        ENG["Security engine<br/>schema, inventory,<br/>rules, scoring"]
        REPO["Repository<br/>parameterized SQL only"]
        AUD["Audit log<br/>hash chain + redaction"]
    end
    DB[("SQLite file<br/>users, sessions, snapshots,<br/>findings, rule config, audit")]
    R[Exported report]

    F -- "TB2 upload" --> U
    U -- "TB1 HTTPS-style request + cookie + CSRF header" --> API
    API --> ENG
    API --> REPO
    API --> AUD
    REPO -- "TB3 disk" --> DB
    AUD --> DB
    API -- "sanitized export" --> R
```

| Boundary | What crosses it | Rule |
|---|---|---|
| **TB1** browser → API | Every HTTP request | Authenticate, check CSRF on changes, authorize the role, validate the body, all on the server |
| **TB2** file → system | The uploaded snapshot | Hostile until the schema accepts it: type, size, structure, fields, no unknown keys |
| **TB3** app → disk | Stored records | Store only what's needed: hashed passwords and session tokens, masked key IDs, no raw upload |

## Threats and mitigations (STRIDE)

| # | STRIDE | Threat | Mitigation in the code | Proved by |
|---|---|---|---|---|
| 1 | Spoofing | Password guessing against `/login` | 5 attempts per minute per user and IP (`auth.rate_limit`), then 429 | `test_api.py::test_login_is_rate_limited` |
| 2 | Spoofing | Learning which usernames exist | Same message and status for wrong user and wrong password; unknown users still run one scrypt check, so timing matches | `test_api.py::test_wrong_user_and_wrong_password_look_identical` |
| 3 | Spoofing | Stolen password database | scrypt (memory-hard) with a random salt per user; constant-time comparison | `test_api.py::test_session_cookie_is_httponly_and_samesite` (login path); seed script stores only `scrypt$` hashes |
| 4 | Spoofing | Session theft or reuse | Random 256-bit token in an `HttpOnly; SameSite=Strict` cookie; only its SHA-256 is stored; 30-minute expiry; logout deletes it on the server | `test_api.py::test_session_cookie_is_httponly_and_samesite`, `::test_expired_session_is_rejected`, `::test_logout_ends_the_session` |
| 5 | Tampering | Cross-site request forgery | Every POST/PUT/PATCH/DELETE must carry the session's `X-CSRF-Token`, compared in constant time | `test_api.py::test_missing_csrf_token_returns_403`, `::test_wrong_csrf_token_returns_403`, `test_admin.py::test_change_without_csrf_token_is_refused` |
| 6 | Elevation of privilege | Viewer or analyst calls an admin URL directly | `require_roles` on every route, checked on the server; generic 403; attempt audited | `test_admin.py::test_non_admin_gets_generic_403`, `::test_non_admin_rule_change_is_refused_and_audited`, `test_api.py::test_viewer_cannot_change_findings_and_is_audited` |
| 7 | Tampering | SQL injection through IDs or filters | All SQL uses `?` placeholders (`repository.py`); filter values allow-listed | `test_api.py::test_unknown_id_returns_404_json_without_stack_trace` (injection IDs), `::test_bad_filter_values_are_rejected` |
| 8 | Tampering | Mass assignment, e.g. adding `"updated_by": "eve"` | Request models use `extra="forbid"` and `StrictBool` | `test_admin.py::test_malformed_body_is_refused` |
| 9 | Tampering | Admin silently weakens a rule (e.g. stale-key limit 90 → 10000) | Change needs `confirm: true`; values validated by the engine; fails closed if validation is unavailable; before/after audited | `test_admin.py::test_change_without_confirmation_is_refused`, `::test_invalid_values_are_refused_and_audited`, `::test_fails_closed_when_validator_is_not_available`, `::test_valid_change_is_saved_and_audited_with_before_and_after` |
| 10 | Repudiation | Someone edits or deletes audit rows to hide an action | SQLite triggers block UPDATE/DELETE; each row is hash-chained to the previous one; `verify_chain` reports the first broken row | `test_audit.py::test_database_blocks_editing_and_deleting`, `::test_tampering_is_detected_at_the_edited_row`, `::test_deleting_a_middle_row_is_detected`, `test_admin.py::test_verify_detects_tampering` |
| 11 | Information disclosure | Passwords or tokens written into logs | Audit details redacted (`password`, `secret`, `token`, `cookie`, `csrf`, `session` → `[REDACTED]`); passwords never passed to the log | `test_audit.py::test_secrets_are_redacted_including_nested`, `test_api.py::test_audit_log_cannot_be_edited_and_has_no_passwords` |
| 12 | Information disclosure | Stack traces or SQL in error responses | Global handlers return only `{"error": {code, message}}`; details stay in the server log | `test_api.py::test_unknown_id_returns_404_json_without_stack_trace` |
| 13 | Information disclosure | Secrets inside an uploaded snapshot (e.g. `secret_access_key`) | Schema rejects unknown fields; errors never echo values; key IDs masked before storage; report export sanitized | `test_engine.py::test_secret_field_in_input_is_rejected`, `::test_access_key_id_is_masked_in_inventory`, `test_api.py::test_invalid_schema_returns_400_without_echoing_secret` *(pending engine)*; `test_report.py` (export) |
| 14 | Information disclosure | XSS through a malicious name in a snapshot | Names restricted to a safe character set; frontend uses `textContent` only; CSP `default-src 'self'` blocks inline scripts | `test_engine.py::test_invalid_snapshots_are_rejected[html-in-name]` *(pending engine)*, `test_api.py::test_security_headers_are_set` |
| 15 | Denial of service | Huge, malformed or wrong-type uploads | 1 MB cap read before parsing, `.json` only, strict schema, list-length limits, 10 uploads per minute | `test_api.py::test_oversized_file_returns_413`, `::test_malformed_json_returns_400`, `::test_wrong_file_type_is_rejected` *(pending engine)* |
| 16 | Denial of service | Dumping the whole audit table in one request | `limit` must be 1–1000; repository clamps it again | `test_admin.py::test_audit_limit_bounds` |
| 17 | Tampering | Replaying the same snapshot to skew history | SHA-256 of the normalized content is unique; repeat → 409 | `test_api.py::test_repeated_submission_returns_409` *(pending engine)* |
| 18 | Tampering | Clickjacking the admin page | `X-Frame-Options: DENY`, CSP `frame-ancestors 'none'` | `test_api.py::test_security_headers_are_set` |

## Residual risks (also in `docs/limitations_ethics.md`)
- **Disk access.** Anyone who can read `data/cloudposture.db` sees snapshot contents and findings; the file is not encrypted at rest. Acceptable for a local demo; production would need disk or database encryption.
- **Whole-chain rewrite.** The hash chain detects a single edited row, but someone with full write access could rebuild every hash. Fix: anchor the latest hash outside the database (e.g. print it in each exported report or sign it).
- **Rate limits reset on restart.** They are kept in memory.
- **No HTTPS locally.** The demo runs on `http://localhost`, so cookies are not marked `Secure`. Set `CPL_COOKIE_SECURE=1` behind HTTPS.
- **Single local admin.** Accounts are created by `scripts/seed_users.py`; there is no self-service password change or MFA.
