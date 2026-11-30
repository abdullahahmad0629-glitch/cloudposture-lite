# Test plan and results  (OWNER: Abdullah)

**Result on `main` (all four parts merged): 107 automated tests — 107 passed, 0 failed (100%).** One real defect found during integration (snapshot names accepted `<script>`) was fixed in PR #12; see [Issues found and fixed](#issues-found-and-fixed). Live end-to-end run in the browser: every step worked, no server errors (screenshots in `docs/screenshots/`).

How to reproduce: `pytest -v` (all tests), `pytest -rs` (skip reasons), `python scripts/measure.py` (metrics).

| Test file | Tests | Passed | Covers |
|---|---|---|---|
| `tests/test_audit.py` | 12 | 12 | hash chain, redaction, append-only, tamper detection |
| `tests/test_admin.py` | 34 | 34 | admin roles, rule changes, audit log, chain verification |
| `tests/test_api.py` | 33 | 33 | login, sessions, CSRF, roles, uploads, safe errors, injection, restart |
| `tests/test_engine.py` | 23 | 23 | T1–T5, edge cases, input validation |
| `tests/test_report.py` | 5 | 5 | sanitized export |
| **Total** | **107** | **107** | |

## Mandatory cases (spec T1–T5)
Ground truth for every fixture is in `fixtures/expected.json`. Each T fixture is `clean.json` with exactly one setting changed, so the expected result is unambiguous.

| ID | Input | Expected result | Actual result | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| T1 public storage | `fixtures/t1_public_storage.json` | 1 finding: `PUBLIC_STORAGE` on `s3:customer-exports`, critical | 1 finding, `PUBLIC_STORAGE` / `s3:customer-exports`, critical, risk 100; evidence `public_access` actual `true`, expected `false` | `test_engine.py::test_t1_public_storage`; `screenshots/06_evidence.jpg` | **Pass** |
| T2 permissive network | `fixtures/t2_open_ingress.json` | 1 finding: `OPEN_INGRESS` on `sg:sg-web` (SSH 22 from `0.0.0.0/0`) | 1 finding, `OPEN_INGRESS` / `sg:sg-web`, high | `test_engine.py::test_t2_permissive_network` | **Pass** |
| T3 missing encryption | `fixtures/t3_missing_encryption.json` | 1 finding: `UNENCRYPTED_STORAGE` on `volume:vol-app-01` | 1 finding, `UNENCRYPTED_STORAGE` / `volume:vol-app-01`, medium | `test_engine.py::test_t3_missing_encryption` | **Pass** |
| T4 stale key | `fixtures/t4_stale_key.json` | 1 finding: `STALE_ACCESS_KEY` on `iam:deploy-bot`; after admin sets 1000 days → 0 | 1 finding; after change to 1000 days, rescan → 0; audit shows before 90 / after 1000 | `test_engine.py::test_t4_stale_key`, `test_api.py::test_admin_threshold_change_changes_result_and_is_audited` | **Pass** |
| T5 logging | `fixtures/t5_logging_disabled.json`, `fixtures/no_cloudtrail.json` | `LOGGING_DISABLED` on `trail:main-trail`; with no trail, on `account:demo-company-sandbox` | both exactly as expected | `test_engine.py::test_t5_logging_disabled` | **Pass** |
| Clean (negative) | `fixtures/clean.json` | 0 findings (HTTPS 443 open and internal SSH are fine) | 0 findings | `test_engine.py::test_clean_snapshot_has_no_findings` | **Pass** |
| All problems | `fixtures/all_violations.json` | exactly the 6 pairs in `expected.json`, highest risk first | 6 findings (1 critical, 2 high, 3 medium), risk 100 → 50 | `test_engine.py::test_all_violations_fixture`, `::test_findings_sorted_highest_risk_first`; `screenshots/05_findings.jpg` | **Pass** |

## T-final: misuse, safe failure, recovery

| Case | Input | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| Malformed JSON | `fixtures/malformed.json` | 400 `MALFORMED_JSON`, nothing stored | 400 `MALFORMED_JSON` | `test_api.py::test_malformed_json_returns_400` | **Pass** |
| Secret field in input | `fixtures/invalid_schema.json` (`secret_access_key`) | 400 `INVALID_SNAPSHOT`, value not echoed | 400, `FAKE-SECRET…` absent from response | `test_api.py::test_invalid_schema_returns_400_without_echoing_secret`, `test_engine.py::test_secret_field_in_input_is_rejected` | **Pass** |
| Oversized file | generated 1.1 MB | 413 `FILE_TOO_LARGE` | 413 | `test_api.py::test_oversized_file_returns_413` | **Pass** |
| Wrong file type | `evil.exe` | `UNSUPPORTED_FILE_TYPE` | 415 `UNSUPPORTED_FILE_TYPE` | `test_api.py::test_wrong_file_type_is_rejected` | **Pass** |
| Repeated submission | `clean.json` twice | 2nd → 409 `DUPLICATE_SNAPSHOT` | 409 | `test_api.py::test_repeated_submission_returns_409` | **Pass** |
| Upload flooding | 11 uploads in one minute | 11th → 429 `RATE_LIMITED` | 429 | end-to-end run (below) | **Pass** |
| Not signed in | 6 protected endpoints, no cookie | 401 `AUTH_REQUIRED` | 401 on all 6 | `test_api.py::test_not_logged_in_returns_401` | **Pass** |
| Viewer uploads | viewer → `POST /api/snapshots` | 403, attempt audited | 403; `access_check / Denied` in audit log | `test_api.py::test_viewer_upload_returns_403_and_is_audited`; `screenshots/09_audit_denied_and_verified.jpg` | **Pass** |
| Viewer calls admin APIs directly | viewer → `PUT /api/admin/rules/…`, `GET /api/admin/audit` | generic 403, audited | 403 both, both in audit log (#13, #14 in screenshot) | live run; `test_admin.py::test_non_admin_gets_generic_403` | **Pass** |
| Analyst on admin endpoints | analyst → 3 admin endpoints | 403, audited | 403, audited | `test_admin.py::test_non_admin_gets_generic_403`, `::test_non_admin_rule_change_is_refused_and_audited` | **Pass** |
| Viewer changes a finding | `PATCH /api/findings/x` | 403, audited | 403, audited | `test_api.py::test_viewer_cannot_change_findings_and_is_audited` | **Pass** |
| Missing / wrong CSRF token | change requests without or with a guessed token | 403 `CSRF_FAILED` | 403 `CSRF_FAILED` | `test_api.py::test_missing_csrf_token_returns_403`, `::test_wrong_csrf_token_returns_403` | **Pass** |
| Password guessing | 6 wrong logins in a minute | 6th → 429 | 429 | `test_api.py::test_login_is_rate_limited` | **Pass** |
| Username probing | wrong password vs unknown user | identical 401 | identical | `test_api.py::test_wrong_user_and_wrong_password_look_identical` | **Pass** |
| Session expiry / logout | expired session; after logout | 401 `SESSION_EXPIRED`; 401 | as expected | `test_api.py::test_expired_session_is_rejected`, `::test_logout_ends_the_session` | **Pass** |
| SQL injection in IDs / filters | `x' OR '1'='1`, `status=x' OR 1=1--` | 404 / 400, no SQL or traceback | as expected | `test_api.py::test_unknown_id_returns_404_json_without_stack_trace`, `::test_bad_filter_values_are_rejected` | **Pass** |
| Safe failure | unknown scan / endpoint | 404 JSON, no stack trace | as expected | same as above | **Pass** |
| Recovery after restart | upload, restart app on same DB | snapshot still listed | still listed | `test_api.py::test_uploaded_snapshot_survives_restart`, `::test_data_survives_restart` | **Pass** |
| Rule change abuse | no confirm; `-5`, `"90"`, extra key; `"yes"` for bool; unknown field | 400 each, nothing saved, audited | as expected | `test_admin.py::test_change_without_confirmation_is_refused`, `::test_invalid_values_are_refused_and_audited`, `::test_malformed_body_is_refused`, `::test_real_validator_rejects_bad_values` | **Pass** |
| Validator unavailable | engine validation removed | fail closed: 503, nothing saved | 503, unchanged | `test_admin.py::test_fails_closed_when_validator_is_not_available` | **Pass** |
| Audit tampering | edit `outcome` / `actor` / `details` of row 2; delete a row | `verify_chain` → invalid at row 2 | `{"valid": false, "broken_at_seq": 2}` | `test_audit.py::test_tampering_is_detected_at_the_edited_row`, `::test_deleting_a_middle_row_is_detected` | **Pass** |
| Audit append-only | `UPDATE`/`DELETE` on `audit_events` | refused by database | `audit_events is append-only` | `test_audit.py::test_database_blocks_editing_and_deleting` | **Pass** |
| No secrets in logs | failed login `wrong-guess-123`; nested secret keys | never stored | absent; keys → `[REDACTED]` | `test_api.py::test_audit_log_cannot_be_edited_and_has_no_passwords`, `test_audit.py::test_secrets_are_redacted_including_nested` | **Pass** |
| Export sanitized | report for a scan with key IDs | key IDs masked, no secrets | as expected | `test_report.py`; end-to-end run | **Pass** |
| Security headers | `GET /` | CSP, `X-Frame-Options: DENY`, `nosniff` | present | `test_api.py::test_security_headers_are_set` | **Pass** |
| HTML in a snapshot name | account `<script>alert(1)</script>` | 400 `INVALID_SNAPSHOT` naming the field, value not echoed | 400, message names `account`, `<script>` absent from response | `test_engine.py::test_invalid_snapshots_are_rejected[html-in-name]`, `test_api.py::test_invalid_snapshot_names_failed_field_without_value` | **Pass** (fixed in #12) |
| Reformatted duplicate | `clean.json` re-uploaded with new indentation and key order | 409 `DUPLICATE_SNAPSHOT` | 409 | `test_api.py::test_reformatted_duplicate_returns_409` | **Pass** |

## Edge cases
| Case | Expected | Actual | Evidence |
|---|---|---|---|
| Key exactly 90 days old | not stale | not flagged | `test_engine.py::test_key_exactly_90_days_is_not_stale` |
| Key 91 days old | stale | flagged | `::test_key_91_days_is_stale` |
| Inactive old key | ignored | ignored | `::test_inactive_old_key_is_ignored` |
| Port range 0–65535 from internet | flagged | flagged | `::test_port_range_0_65535_from_internet_is_flagged` |
| HTTPS 443 open to internet | not flagged | not flagged | `::test_https_open_to_internet_is_not_flagged` |
| Threshold raised to 1000 days | stale key no longer flagged | not flagged | `::test_stale_key_threshold_is_configurable` |
| Rule disabled | no findings for it | none | `::test_disabled_rule_finds_nothing` |
| Key ID in inventory | masked | `AKIA****OY01` | `::test_access_key_id_is_masked_in_inventory`; `screenshots/03_asset_inventory.jpg` |
| Empty snapshot, future date, `"no"` for a bool, duplicate IDs, `<script>` in a name | rejected | rejected | `::test_invalid_snapshots_are_rejected` (all 5 cases) |

## End-to-end run (live system)
**In the browser**, following the README: seed users → start server → analyst signs in → uploads `all_violations.json` (8 assets) → scan (6 findings, 0.3 ms) → evidence → viewer signs in (read-only UI; direct API calls to upload, change a rule and read the audit log all → 403) → admin opens the audit log, which shows the denied attempts → **"Hash chain is intact"**. Server log: no errors.

**Scripted** (same app, every fixture): all 8 fixtures match `expected.json`; accept a risk with note and confirmation; export (key IDs masked, no secrets); bad files rejected; 11th upload in a minute → 429; duplicate → 409; viewer upload/export → 403; admin changes the stale-key limit 90 → 1000 and the T4 rescan goes 1 → 0 findings; audit log contains every action type; chain valid. **26 / 26 checks passed.**

Screenshots: `01_login` · `02_upload_success` · `03_asset_inventory` · `04_scan_finished` · `05_findings` · `06_evidence` · `07_rules_admin` · `08_viewer_read_only` · `09_audit_denied_and_verified` (all in `docs/screenshots/`).

## Measurements (rule-based project)
Output of `python scripts/measure.py` (each scan repeated 200 times; median shown):

```
fixture                        expected  found  FP  FN  median ms
all_violations.json                   6      6   0   0     0.0466
clean.json                            0      0   0   0     0.0312
no_cloudtrail.json                    1      1   0   0     0.0137
t1_public_storage.json                1      1   0   0     0.0335
t2_open_ingress.json                  1      1   0   0     0.0333
t3_missing_encryption.json            1      1   0   0     0.0305
t4_stale_key.json                     1      1   0   0     0.0551
t5_logging_disabled.json              1      1   0   0     0.0360

Rule coverage: 5/5 rules proven by a fixture
True positives: 12   False positives: 0   False negatives: 0
Precision: 100.0%
Recall:    100.0%
```

| Metric | Value |
|---|---|
| Rule coverage | **5 / 5** rules proven by a fixture |
| False positives | **0** (including `clean.json`, 0 findings) |
| False negatives | **0** |
| Precision / recall | **100% / 100%** on the 8 synthetic fixtures (12 expected findings) |
| Median engine decision latency | **0.01–0.06 ms** per snapshot |
| Scan latency through the API (`duration_ms`) | **0.3 ms** for `all_violations.json` (`screenshots/04_scan_finished.jpg`) |
| Automated tests passing | **107 / 107 (100%)**; target ≥ 80% |

These figures describe the synthetic fixtures only; see `docs/limitations_ethics.md`.

## Issues found and fixed
Integrating all four parts and running the full suite surfaced these, all now resolved:

| Issue | How it was found | Fix |
|---|---|---|
| Snapshot names accepted any text (e.g. `<script>alert(1)</script>`) with no length limit. Not exploitable (the UI uses `textContent`; CSP blocks inline scripts), but a missing defence-in-depth layer | `test_engine.py::test_invalid_snapshots_are_rejected[html-in-name]` failed after the engine was merged | Issue #8 → PR #12: names limited to 1–128 characters from a safe set |
| `INVALID_SNAPSHOT` didn't say which field was wrong (FR-1 "clear result") | review of the upload endpoint | PR #12: message lists failing field locations, never the submitted value |
| The same snapshot with different whitespace wasn't detected as a duplicate | review of the upload endpoint | PR #12: hash of the normalised content; `test_reformatted_duplicate_returns_409` |
| Two tests expected the upload response key `snapshot_id`; the endpoint returns `id` | tests failed on integration | PR #6: tests corrected; `CONTRACTS.md` updated |
