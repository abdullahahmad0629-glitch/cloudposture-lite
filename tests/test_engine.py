"""Engine tests (no server).  OWNER: Abdullah (with Saad)

Ground truth for every fixture is in fixtures/expected.json.
Remove the @todo marker from each test once you write it.
"""
import pytest

todo = pytest.mark.skip(reason="TODO(Abdullah)")


@todo
def test_t1_public_storage():          # fixtures/t1_public_storage.json
    ...


@todo
def test_t2_permissive_network():      # fixtures/t2_open_ingress.json
    ...


@todo
def test_t3_missing_encryption():      # fixtures/t3_missing_encryption.json
    ...


@todo
def test_t4_stale_key():               # fixtures/t4_stale_key.json
    ...


@todo
def test_t5_logging_disabled():        # fixtures/t5_logging_disabled.json + no_cloudtrail.json
    ...


@todo
def test_clean_snapshot_has_no_findings():   # no false positives
    ...


@todo
def test_key_exactly_90_days_is_not_stale():
    ...


@todo
def test_inactive_old_key_is_ignored():
    ...


@todo
def test_port_range_0_65535_from_internet_is_flagged():
    ...


@todo
def test_secret_field_in_input_is_rejected():   # fixtures/invalid_schema.json
    ...
