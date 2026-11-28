"""API + security tests (T-final and misuse cases).  OWNER: Abdullah

Remove the @todo marker from each test once you write it.
"""
import pytest

todo = pytest.mark.skip(reason="TODO(Abdullah)")


@todo
def test_malformed_json_returns_400():            # fixtures/malformed.json
    ...


@todo
def test_invalid_schema_returns_400_without_echoing_secret():   # fixtures/invalid_schema.json
    ...


@todo
def test_oversized_file_returns_413():
    ...


@todo
def test_not_logged_in_returns_401():
    ...


@todo
def test_viewer_upload_returns_403_and_is_audited():
    ...


@todo
def test_missing_csrf_token_returns_403():
    ...


@todo
def test_repeated_submission_returns_409():
    ...


@todo
def test_unknown_id_returns_404_json_without_stack_trace():
    ...


@todo
def test_data_survives_restart():
    ...


@todo
def test_admin_threshold_change_changes_result_and_is_audited():
    ...


@todo
def test_audit_log_cannot_be_edited_and_has_no_passwords():
    ...
