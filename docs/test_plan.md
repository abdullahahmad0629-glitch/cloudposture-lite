# Test plan and results  (OWNER: Abdullah)

**Status (run on branch `abdullah/seed-and-docs`): 105 automated tests, 72 passed, 33 skipped, 0 failed.** The 33 skipped tests wait for Saad's engine and upload endpoint, and run automatically once those are merged. Then re-run, fill the **pending** rows below, and paste `scripts/measure.py` output into Measurements.

How to reproduce: `pytest -v` (all), `pytest -rs` (shows why tests are skipped), `python scripts/measure.py` (metrics).

## Mandatory cases (spec T1–T5)
Ground truth for every fixture is in `fixtures/expected.json`. Each T fixture is `clean.json` with exactly one setting changed.

| ID | Input | Expected result | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| T1 public storage | `fixtures/t1_public_storage.json` | 1 finding: `PUBLIC_STORAGE` on `s3:customer-exports`, critical, evidence `public_access: true`, expected `false` | pending engine | `test_engine.py::test_t1_public_storage` + screenshot | pending |
| T2 permissive network | `fixtures/t2_open_ingress.json` | 1 finding: `OPEN_INGRESS` on `sg:sg-web` (SSH 22 from `0.0.0.0/0`) | pending engine | `test_engine.py::test_t2_permissive_network` | pending |
| T3 missing encryption | `fixtures/t3_missing_encryption.json` | 1 finding: `UNENCRYPTED_STORAGE` on `volume:vol-app-01` | pending engine | `test_engine.py::test_t3_missing_encryption` | pending |
| T4 stale key | `fixtures/t4_stale_key.json` | 1 finding: `STALE_ACCESS_KEY` on `iam:deploy-bot` (537 days > 90); after admin sets 1000 days → 0 findings | pending engine | `test_engine.py::test_t4_stale_key`, `test_api.py::test_admin_threshold_change_changes_result_and_is_audited` | pending |
| T5 logging | `fixtures/t5_logging_disabled.json`, `fixtures/no_cloudtrail.json` | `LOGGING_DISABLED` on `trail:main-trail`; with no trail, on `account:demo-company-sandbox` | pending engine | `test_engine.py::test_t5_logging_disabled` | pending |
| Clean (negative) | `fixtures/clean.json` | 0 findings (HTTPS 443 open and internal SSH are not flagged) | pending engine | `test_engine.py::test_clean_snapshot_has_no_findings` | pending |
| All problems | `fixtures/all_violations.json` | exactly the 6 pairs in `expected.json`, highest risk first | pending engine | `test_engine.py::test_all_violations_fixture`, `::test_findings_sorted_highest_risk_first` | pending |

## T-final: misuse, safe failure, recovery

| Case | Input | Expected | Actual | Evidence | Pass/Fail |
|---|---|---|---|---|---|
| Not signed in | GET/POST/PATCH on 5 protected endpoints, no cookie | 401 `AUTH_REQUIRED` | 401 `AUTH_REQUIRED` on all 5 | `test_api.py::test_not_logged_in_returns_401` | **Pass** |
| Wrong role | analyst and viewer on 3 admin endpoints | generic 403 `FORBIDDEN`, attempt audited | 403 on all 6; `access_check / denied` in audit log | `test_admin.py::test_non_admin_gets_generic_403`, `::test_non_admin_rule_change_is_refused_and_audited` | **Pass** |
| Viewer changes a finding | `PATCH /api/findings/x` as viewer | 403, audited | 403, audited | `test_api.py::test_viewer_cannot_change_findings_and_is_audited` | **Pass** |
| Missing / wrong CSRF token | PATCH or PUT without, or with a guessed, `X-CSRF-Token` | 403 `CSRF_FAILED` | 403 `CSRF_FAILED` | `test_api.py::test_missing_csrf_token_returns_403`, `::test_wrong_csrf_token_returns_403` | **Pass** |
| Password guessing | 6 wrong logins in a minute | 6th → 429 `RATE_LIMITED` | 429 | `test_api.py::test_login_is_rate_limited` | **Pass** |
| Username probing | wrong password vs unknown user | identical 401 | identical | `test_api.py::test_wrong_user_and_wrong_password_look_identical` | **Pass** |
| Session expiry / logout | expired session; after logout | 401 `SESSION_EXPIRED`; 401 | as expected | `test_api.py::test_expired_session_is_rejected`, `::test_logout_ends_the_session` | **Pass** |
| SQL injection in IDs | `/api/scans/x' OR '1'='1/findings` | 404 JSON, no SQL or traceback | 404, clean JSON | `test_api.py::test_unknown_id_returns_404_json_without_stack_trace` | **Pass** |
| Bad filter values | `severity=evil`, `status=x' OR 1=1--` | 400 | 400 | `test_api.py::test_bad_filter_values_are_rejected` | **Pass** |
| Safe failure | unknown scan / endpoint | 404 `NOT_FOUND`, no stack trace | as expected | `test_api.py::test_unknown_id_returns_404_json_without_stack_trace` | **Pass** |
| Recovery after restart | log in, restart app on same DB | data still there | login event still in audit log | `test_api.py::test_data_survives_restart` | **Pass** |
| Rule change abuse | no confirm; `-5`, `"90"`, extra key; `"yes"` for bool; unknown field | 400 each, nothing saved, rejection audited | as expected | `test_admin.py::test_change_without_confirmation_is_refused`, `::test_invalid_values_are_refused_and_audited`, `::test_malformed_body_is_refused` | **Pass** |
| Validator unavailable | engine validation not present | fail closed: 503, nothing saved | 503, unchanged | `test_admin.py::test_fails_closed_when_validator_is_not_available` | **Pass** |
| Traceable config change | admin sets `max_age_days` 90 → 1000 | saved; audit shows before 90 / after 1000 | as expected | `test_admin.py::test_valid_change_is_saved_and_audited_with_before_and_after` | **Pass** |
| Audit tampering | edit `outcome` / `actor` / `details` of row 2; delete a row | `verify_chain` → invalid at row 2 | `{"valid": false, "broken_at_seq": 2}` | `test_audit.py::test_tampering_is_detected_at_the_edited_row`, `::test_deleting_a_middle_row_is_detected`, `test_admin.py::test_verify_detects_tampering` | **Pass** |
| Audit append-only | `UPDATE`/`DELETE` on `audit_events` | refused by the database | `DatabaseError: audit_events is append-only` | `test_audit.py::test_database_blocks_editing_and_deleting` | **Pass** |
| No secrets in logs | failed login with password `wrong-guess-123`; nested secret keys | never stored | not present; keys → `[REDACTED]` | `test_api.py::test_audit_log_cannot_be_edited_and_has_no_passwords`, `test_audit.py::test_secrets_are_redacted_including_nested` | **Pass** |
| Security headers | `GET /` | CSP `default-src 'self'`, `X-Frame-Options: DENY`, `nosniff` | present | `test_api.py::test_security_headers_are_set` | **Pass** |
| Export sanitized | report with full key IDs and secret-looking fields | key IDs masked, secrets dropped | as expected | `test_report.py` (Dawood) | **Pass** |
| Malformed JSON | `fixtures/malformed.json` | 400 `MALFORMED_JSON`, nothing stored | pending engine | `test_api.py::test_malformed_json_returns_400` | pending |
| Invalid schema / secret field | `fixtures/invalid_schema.json` | 400 `INVALID_SNAPSHOT`, secret value not echoed | pending engine | `test_api.py::test_invalid_schema_returns_400_without_echoing_secret` | pending |
| Oversized file | 1.1 MB generated | 413 `FILE_TOO_LARGE` | pending engine | `test_api.py::test_oversized_file_returns_413` | pending |
| Wrong file type | `evil.exe` | `UNSUPPORTED_FILE_TYPE` | pending engine | `test_api.py::test_wrong_file_type_is_rejected` | pending |
| Repeated submission | `clean.json` twice | 2nd → 409 `DUPLICATE_SNAPSHOT` | pending engine | `test_api.py::test_repeated_submission_returns_409` | pending |
| Viewer uploads | viewer → `POST /api/snapshots` | 403, audited | pending engine | `test_api.py::test_viewer_upload_returns_403_and_is_audited` | pending |

## Edge cases (pending engine)
Key exactly 90 days old (not stale) · 91 days (stale) · inactive old key (ignored) · port range 0–65535 from the internet (flagged) · HTTPS open to the internet (not flagged) · threshold configurable · disabled rule finds nothing · key ID masked in inventory · invalid input: empty, future date, `"no"` instead of `false`, duplicate IDs, `<script>` in a name. All in `tests/test_engine.py`.

## Measurements (rule-based project)
Run `python scripts/measure.py` after the engine is merged and paste the output here.

| Metric | Value |
|---|---|
| Rule coverage (rules proven by a fixture) | pending /5 |
| False positives | pending |
| False negatives | pending |
| Precision / recall | pending |
| Median engine decision latency | pending ms |
| Scan latency through the API (`duration_ms`) | pending ms |
| Automated tests passing | 72 / 72 run (100%); 105 total incl. pending; target ≥ 80% |
