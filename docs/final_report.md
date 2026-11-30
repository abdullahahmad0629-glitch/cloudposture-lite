# CloudPosture Lite: Cloud Configuration Auditor — Final Report

**Course:** Information Security · **Proposal:** 16 (Class 2, Group 1) · **Domain:** Cloud Security
**Team:** Husnain (backend core) · Saad (security engine) · Dawood (frontend, reporting) · Abdullah (audit, admin, testing, documentation)
**Repository:** https://github.com/abdullahahmad0629-glitch/cloudposture-lite

## Summary
CloudPosture Lite is a working, locally run web application that audits exported AWS-style configuration snapshots against five security rules. Every finding is explained with evidence, scored, and tracked through a remediation and exception workflow. The application itself is protected by authenticated sessions, three server-enforced roles, CSRF protection, strict input validation, rate limiting, safe errors, and a hash-chained, append-only audit log.

On the synthetic evaluation set it detects every seeded misconfiguration with **0 false positives and 0 false negatives** (5/5 rules covered), in under 0.1 ms per snapshot. All **107** automated tests pass. Testing found two defects, an input-validation gap and data left in the page after logout, and both were fixed before submission (section 7.4).

---

## 1. Problem and purpose
Most cloud breaches come from misconfiguration rather than sophisticated attacks: storage left public, admin ports open to the internet, unencrypted data, long-lived credentials, logging switched off. Security teams often hold raw configuration exports but lack a small, understandable tool that turns them into a defensible decision.

CloudPosture Lite accepts a controlled input (a JSON snapshot of an account's configuration), analyses it with explicit, versioned rules, shows an explainable result, and keeps enough evidence (stored rule settings, findings with evidence, an audit trail) for a reviewer to reproduce any decision. It runs entirely offline on synthetic data: no AWS account, no paid service and no external target is involved.

**Users.** An **administrator** configures rules and reviews audit records; an **analyst** runs the normal workflow (import, scan, decide, export); a **viewer** can read results only. All authorization is enforced by the server.

## 2. Requirements and how each is met

| FR | Requirement | How it is met | Evidence |
|---|---|---|---|
| FR-1 | **Snapshot import** — validate input, report a clear result, record security-relevant actions | `.json` only, 1 MB limit read before parsing, strict schema (unknown fields such as `secret_access_key` rejected), duplicate detection by SHA-256, 10 uploads/min per user; stable error codes; every outcome audited | `test_api.py::test_malformed_json_returns_400`, `::test_invalid_schema_returns_400_without_echoing_secret`, `::test_oversized_file_returns_413`, `::test_wrong_file_type_is_rejected`, `::test_repeated_submission_returns_409`; `screenshots/02_upload_success.jpg` |
| FR-2 | **Asset inventory** | Validated snapshot normalised into a flat asset list (account, bucket, security group, volume, database, IAM user, trail); access key IDs masked before storage; raw upload not kept | `test_engine.py::test_access_key_id_is_masked_in_inventory`; `screenshots/03_asset_inventory.jpg` |
| FR-3 | **Rule engine** | Five versioned rules (table below); each hit carries a reason and `{field, actual, expected}` evidence; "today" is the snapshot's `captured_at`, so results are reproducible | `test_engine.py::test_t1_public_storage`, `::test_t2_permissive_network`, `::test_t3_missing_encryption`, `::test_t4_stale_key`, `::test_t5_logging_disabled`, `::test_clean_snapshot_has_no_findings` |
| FR-4 | **Risk prioritization** | Score = severity weight (critical 90, high 70, medium 50, low 20) + 10 when internet-exposed, capped at 100, with a text explanation; highest risk first | `test_engine.py::test_findings_sorted_highest_risk_first`; `screenshots/05_findings.jpg` |
| FR-5 | **Evidence view** | Findings page with severity/status filters; each finding expands to field, actual, expected, score explanation, recommendation and rule version | `test_engine.py::test_every_finding_is_explainable`; `screenshots/06_evidence.jpg` |
| FR-6 | **Remediation and exception workflow** | Mark fixed / accept risk / reopen; accepting a risk needs a written reason (≥ 10 characters) **and** explicit confirmation, enforced by the server; every change audited with old and new status; sanitized JSON export | `test_report.py`; end-to-end run in `test_plan.md`; viewer blocked: `test_api.py::test_viewer_cannot_change_findings_and_is_audited` |

**The five rules (mandatory tests T1–T5):**

| Rule | Detects | Severity | Adjustable setting |
|---|---|---|---|
| `PUBLIC_STORAGE` (T1) | bucket with `public_access: true` | critical | — |
| `OPEN_INGRESS` (T2) | inbound rule from `0.0.0.0/0` or `::/0` covering a sensitive port | high | `sensitive_ports` (default 22, 3389) |
| `UNENCRYPTED_STORAGE` (T3) | bucket, volume or database with `encrypted: false` | medium | — |
| `STALE_ACCESS_KEY` (T4) | active key older than the limit on the capture date | high | `max_age_days` (default 90, range 1–3650) |
| `LOGGING_DISABLED` (T5) | CloudTrail not logging, or no trail at all | medium | — |

## 3. Architecture
The system follows the required five-layer design. Security logic lives in the server and engine, never only in the browser.

```
┌───────────────────────────┐   HTTP + session cookie + CSRF header
│ 1. Browser  (static/)      │──────────────────────────────────────┐
│ validated input,           │                                      ▼
│ explainable output         │   ┌────────────────────────────────────────────┐
└───────────────────────────┘   │ 2. API layer  (app/routers/, app/auth.py,  │
                                 │    app/main.py)                            │
                                 │ authentication, authorization, CSRF, rate  │
                                 │ limits, business rules, safe errors        │
                                 └───────┬──────────────────────┬─────────────┘
                                         ▼                      ▼
                     ┌──────────────────────────────┐  ┌──────────────────────────────┐
                     │ 3. Security engine            │  │ 4. Repository + audit         │
                     │    (app/engine/)              │  │    (app/repository.py,        │
                     │ schema → inventory → rules → │  │     app/db.py, app/audit.py)  │
                     │ scoring; pure functions      │  │ parameterized SQL; append-    │
                     └──────────────────────────────┘  │ only, hash-chained audit log  │
                                                       └──────────────┬───────────────┘
 5. Test fixtures (fixtures/): synthetic snapshots +                  ▼
    expected results (ground truth)                          SQLite file (data/)
```

**Data model** (`app/db.py`): `users`, `sessions` (token hash, CSRF token, expiry), `snapshots`, `assets`, `scans` (engine version and the exact rule settings used), `findings`, `rule_config`, `audit_events`.
**Interfaces between modules** are fixed in `docs/CONTRACTS.md` (input schema, asset and finding formats, API, error codes).

**Who built what**

| Member | Contribution |
|---|---|
| Husnain | database schema and connection, repository (all SQL), password hashing, sessions, CSRF, `require_roles`, rate limiting, error handling, security headers, scan / findings / status endpoints |
| Saad | snapshot schema validation, asset inventory, the five rules, risk scoring, upload / snapshot / asset endpoints, fixtures |
| Dawood | complete web interface (login, upload, inventory, scans, scan comparison, findings, evidence, admin rules, audit log), sanitized report export |
| Abdullah | hash-chained audit log, admin endpoints, seed and metrics scripts, test suite (`conftest`, audit, admin, API, engine tests), integration fixes (name validation and clearer upload errors, PR #12; clearing the page on logout and session loss, PR #15), threat model, test plan, user/admin guide, limitations and ethics, this report |

## 4. Threats
The full model is in `docs/threat_model.md`: assets, a data-flow diagram with three trust boundaries, and 18 STRIDE threats each mapped to a mitigation and the test that proves it.

**What we protect:** user credentials, session tokens, snapshot contents and findings (they describe exploitable weaknesses), rule configuration, and the integrity of the audit log.

**Where untrusted input enters:**
- **TB1, browser → API:** every HTTP request, including direct calls that bypass the interface.
- **TB2, uploaded file → system:** the snapshot is hostile until the schema accepts it.
- **TB3, application → disk:** whatever is stored can be read by anyone with file access.

## 5. Security controls

| Control | Implementation | Evidence |
|---|---|---|
| Password storage | scrypt (N=2¹⁴, r=8, p=1), random 16-byte salt per user, constant-time comparison; random initial passwords from `scripts/seed_users.py` | `test_api.py::test_wrong_user_and_wrong_password_look_identical` |
| Brute-force protection | 5 logins per minute per username + IP → 429; unknown usernames take the same time (dummy hash) and get the same message | `test_api.py::test_login_is_rate_limited` |
| Sessions | 256-bit random token in an `HttpOnly; SameSite=Strict` cookie, only its SHA-256 stored, 30-minute expiry, deleted on logout | `test_api.py::test_session_cookie_is_httponly_and_samesite`, `::test_expired_session_is_rejected`, `::test_logout_ends_the_session` |
| CSRF | per-session token required in `X-CSRF-Token` on every state-changing request | `test_api.py::test_missing_csrf_token_returns_403`, `::test_wrong_csrf_token_returns_403` |
| Authorization (least privilege) | `require_roles(...)` on every route, checked on the server; denials get a generic 403 and are audited | `test_admin.py::test_non_admin_gets_generic_403`; live: viewer's direct API calls blocked (`screenshots/09_audit_denied_and_verified.jpg`) |
| Input validation | strict Pydantic models (`extra="forbid"`, strict booleans and integers), CIDR and port checks, size and list limits, allow-listed filters | `test_engine.py::test_secret_field_in_input_is_rejected`, `test_admin.py::test_malformed_body_is_refused` |
| Injection | all SQL parameterized in one module (`repository.py`) | `test_api.py::test_unknown_id_returns_404_json_without_stack_trace` (injection IDs), `::test_bad_filter_values_are_rejected` |
| Secret protection | secrets rejected at input; key IDs masked; audit details redacted (password/secret/token/cookie/csrf/session); sanitized export; credentials file and database git-ignored | `test_audit.py::test_secrets_are_redacted_including_nested`, `test_report.py`; repository contains no secrets |
| Safe errors | stable `{"error": {code, message}}`; stack traces only in the server log | `test_api.py::test_unknown_id_returns_404_json_without_stack_trace` |
| High-impact actions | accepting a risk and changing a rule both require explicit confirmation; rule values validated by the engine; fails closed if validation is unavailable | `test_admin.py::test_change_without_confirmation_is_refused`, `::test_fails_closed_when_validator_is_not_available` |
| Security logging | every login, logout, import, scan, status change, export, configuration change and denied attempt recorded | `test_admin.py::test_valid_change_is_saved_and_audited_with_before_and_after`; `screenshots/09_audit_denied_and_verified.jpg` |
| Log integrity | database triggers block UPDATE/DELETE; each row stores `sha256(previous hash + event)`; **Verify hash chain** reports the first altered row | `test_audit.py::test_tampering_is_detected_at_the_edited_row`, `::test_database_blocks_editing_and_deleting` |
| Browser hardening | CSP `default-src 'self'`, `X-Frame-Options: DENY`, `nosniff`, `no-store` on API responses; interface renders data with `textContent` only | `test_api.py::test_security_headers_are_set` |

## 6. Implementation decisions
- **Reproducible decisions.** Each scan stores the engine version and the exact rule settings it used, and rule ages are measured from the snapshot's capture date. Re-scanning the same snapshot with the same settings always gives the same result, and an old result stays explainable after an admin changes a threshold.
- **Explainability over cleverness.** Rules are explicit checks, and the risk score is a simple, stated formula. Every finding names the field, the actual value and the expected value, never just "unsafe".
- **Fail closed.** If a rule's parameters cannot be validated, the change is refused (503) rather than stored unchecked.
- **Data minimisation.** The raw upload is not stored, secrets are rejected at the boundary, key IDs are masked before they reach the database, and logs are redacted.
- **One place for each concern.** All SQL is in `repository.py`, all role checks go through `require_roles`, and all logging goes through `audit.record`. This keeps security logic reviewable in a few files.
- **Tamper evidence without infrastructure.** A hash chain plus database triggers gives verifiable log integrity on a single laptop, with no external service.

## 7. Testing and results
Complete tables are in `docs/test_plan.md`.

### 7.1 Automated tests
**107 tests, 107 passing (100%)** — above the 80% requirement.

| File | Tests | Passing | Focus |
|---|---|---|---|
| `test_audit.py` | 12 | 12 | hash chain, redaction, append-only, tampering |
| `test_admin.py` | 34 | 34 | admin authorization, rule changes, audit endpoints |
| `test_api.py` | 33 | 33 | authentication, sessions, CSRF, roles, uploads, injection, safe errors, restart |
| `test_engine.py` | 23 | 23 | T1–T5, edge cases, input validation |
| `test_report.py` | 5 | 5 | sanitized export |

The suite covers normal use (T1–T5, clean snapshot), invalid input (malformed, oversized, wrong type, secret fields), unauthorized actions (no session, wrong role, missing CSRF token), repeated submission, safe failure, recovery after restart, and edge cases (a key exactly 90 days old, inactive keys, full port ranges, HTTPS left open).

### 7.2 Detection measurements
From `python scripts/measure.py` against `fixtures/expected.json`:

| Metric | Result |
|---|---|
| Rule coverage | **5 / 5** rules proven by a fixture |
| True positives | 12 |
| False positives | **0** (the clean snapshot produces 0 findings) |
| False negatives | **0** |
| Precision / recall | 100% / 100% |
| Engine decision latency (median) | 0.01–0.06 ms per snapshot |
| Scan through the API | 0.3 ms for the 8-asset snapshot |

### 7.3 Live demonstration
Following the README on a clean database: analyst uploads and scans `all_violations.json` (8 assets, 6 findings: 1 critical, 2 high, 3 medium); evidence is shown for each finding; a viewer's direct API calls to upload, change a rule and read the audit log are all refused with 403 and recorded; the admin's audit log shows these denials and reports **"Hash chain is intact"**. The server log contained no errors. Screenshots 01–09 in `docs/screenshots/`.

### 7.4 Defects found and fixed
When all four parts were integrated, `test_engine.py::test_invalid_snapshots_are_rejected[html-in-name]` failed: snapshot names accepted any text, including `<script>alert(1)</script>`, with no length limit. It was **not exploitable**, because the interface writes names with `textContent` and the Content Security Policy blocks inline scripts, but it removed a layer of defence that threat #14 relies on. It was tracked as issue #8 and fixed in PR #12: names are now 1–128 characters from a safe set. The same PR made `INVALID_SNAPSHOT` name the failing fields (never their values) and made duplicate detection work on the normalised content; both are covered by new tests (`test_api.py::test_invalid_snapshot_names_failed_field_without_value`, `::test_reformatted_duplicate_returns_409`).

A second defect was found during manual testing: logging out, or losing a session, only **hid** the application view. Data already loaded stayed in the page, including open panels and, after an admin session, the rules table and audit log. If a different user then signed in in the same browser tab, that data could reappear, and the admin's audit log remained in the HTML where developer tools could read it. The server was never affected and still refused every unauthorized request. Fixed in PR #15: logout and session loss now reload the page, so nothing from the previous session survives, and the "signed out" or "session expired" notice is carried across the reload. Verified in the browser: after an admin logs out, 0 audit, rule or asset rows remain in the page, and a viewer who signs in next starts clean.

**No security defect is open.** In particular, there is no unresolved authorization, injection, secret-exposure or unsafe-file-handling defect.

## 8. Limitations
Full statement in `docs/limitations_ethics.md`. In brief:
- Five rules only; a clean result means "none of these five", not "secure".
- A simplified snapshot format, not raw AWS API output.
- Accuracy is measured on synthetic fixtures, not real accounts.
- The risk score ignores business context and data sensitivity.
- The database is not encrypted at rest.
- Someone with full disk write access could rebuild the whole hash chain (anchoring the latest hash outside the database would fix this).
- Rate limits reset on restart; the local demo runs over HTTP; there is no MFA or account-management screen.

## 9. Ethical considerations
- **Authorization:** analyse only accounts you own or have written permission to assess. The tool never connects to any external system.
- **Data handling:** secrets are rejected and key IDs masked, but findings and reports still describe exploitable weaknesses and must be shared only with people who need them.
- **Responsible disclosure:** a real misconfiguration found during an authorised assessment is reported privately to its owner.
- **Accountability:** every action is attributed to a named user, and risk acceptance needs a written reason. Users are told their actions are logged.
- **Honesty:** results are reported with their limits and every claim here links to a test, measurement or screenshot.

## 10. Setup, use and recovery
- **Install and run:** `README.md` (Python 3.11+, `pip install -r requirements.txt`, `python scripts/seed_users.py`, `uvicorn app.main:app`).
- **How to use each role:** `docs/user_admin_guide.md`.
- **Demo script:** `README.md`, "Demo script".
- **Reproduce the results:** `pytest -v` and `python scripts/measure.py`.

### 10.1 Recovery

| Situation | What to do |
|---|---|
| Lost or leaked demo passwords | `python scripts/seed_users.py --reset`: issues new random passwords, ends those users' sessions, and records `password_reset` in the audit log. |
| "Too many attempts" at login | Wait one minute. Limits are kept in memory, so a server restart also clears them. |
| Session expired | Sign in again. The page reloads clean, so nothing from the old session remains. |
| Server crashed or was restarted | Start it again with `uvicorn app.main:app`. All data is in `data/cloudposture.db` and survives restarts (`test_data_survives_restart`, `test_uploaded_snapshot_survives_restart`). |
| Back up the data | Stop the server, then copy the whole `data/` folder. The database uses SQLite WAL mode, so include `cloudposture.db-wal` and `-shm` if present. Restore by copying the folder back while the server is stopped. |
| Start completely fresh | Stop the server, delete `data/`, and run `python scripts/seed_users.py` again. |
| A rule was misconfigured | An admin sets it back in **Rules** (defaults: `max_age_days` 90, `sensitive_ports` [22, 3389]). Earlier scans keep the settings they were run with, so their results stay explainable. |
| **Verify hash chain** reports tampering | Treat every event from `broken_at_seq` onward as untrusted. Keep a copy of `data/` as evidence, check who had access to that folder, and compare against the latest backup. Do not try to "repair" the log: it is append-only by design. |

## 11. Team workflow
Work was split by layer, with interfaces agreed first in `docs/CONTRACTS.md` so members could build in parallel. Each part was developed on its own branch and integrated through pull requests (#1–#15), with the test suite run before each merge. Tests for parts not yet merged were written against the contracts and enabled automatically once the code arrived. Remaining work was tracked as GitHub issues (#8–#10). Integration and manual testing surfaced an unclear upload response field (PR #6), the name-validation gap (#8 → PR #12), two smaller upload improvements (PR #12) and data left in the page after logout (PR #15); all are fixed.
