"""Engine tests (no server).  OWNER: Abdullah (with Saad)

Ground truth for every fixture is in fixtures/expected.json: the exact [rule_id, asset_id]
pairs each file must produce, nothing more and nothing less. These tests skip until
Saad's engine is merged, then run automatically.
"""
import json
from datetime import date

import pytest
from pydantic import ValidationError

from conftest import EXPECTED, FIXTURES, needs_engine

pytestmark = needs_engine


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def scan(data: dict, config: dict | None = None) -> list[dict]:
    from app.engine import Snapshot, analyze, build_inventory, default_rule_config
    snap = Snapshot.model_validate(data)
    return analyze(build_inventory(snap), config or default_rule_config(), snap.captured_at)


def found(findings) -> list[list[str]]:
    return sorted([f["rule_id"], f["asset_id"]] for f in findings)


def check_fixture(name: str):
    assert found(scan(load(name))) == sorted(EXPECTED[name])


def snapshot(**resources) -> dict:
    """A minimal valid snapshot with logging on, plus whatever resources a test adds."""
    base = {"account": "edge-test", "captured_at": "2026-11-20",
            "cloudtrail": [{"name": "main-trail", "is_logging": True, "multi_region": True}]}
    base.update(resources)
    return base


# ---------------------------------------------------------------- T1-T5: one problem per fixture
def test_t1_public_storage():
    check_fixture("t1_public_storage.json")


def test_t2_permissive_network():
    check_fixture("t2_open_ingress.json")


def test_t3_missing_encryption():
    check_fixture("t3_missing_encryption.json")


def test_t4_stale_key():
    check_fixture("t4_stale_key.json")


def test_t5_logging_disabled():
    check_fixture("t5_logging_disabled.json")
    check_fixture("no_cloudtrail.json")      # no trail at all is flagged on the account


def test_all_violations_fixture():
    check_fixture("all_violations.json")


def test_clean_snapshot_has_no_findings():
    assert scan(load("clean.json")) == []     # no false positives


def test_every_finding_is_explainable():
    for f in scan(load("all_violations.json")):
        assert f["reason"] and f["recommendation"] and f["score_reason"] and f["rule_version"]
        assert {"field", "actual", "expected"} <= set(f["evidence"])


def test_findings_sorted_highest_risk_first():
    scores = [f["risk_score"] for f in scan(load("all_violations.json"))]
    assert scores == sorted(scores, reverse=True)


# ---------------------------------------------------------------- edge cases
def key_user(created: str, active: bool = True) -> dict:
    return {"iam_users": [{"name": "edge-bot", "access_keys": [
        {"id": "AKIAEXAMPLEEDGE0001", "created": created, "active": active}]}]}


def test_key_exactly_90_days_is_not_stale():
    assert (date(2026, 11, 20) - date(2026, 8, 22)).days == 90
    assert scan(snapshot(**key_user("2026-08-22"))) == []


def test_key_91_days_is_stale():
    assert [f["rule_id"] for f in scan(snapshot(**key_user("2026-08-21")))] == ["STALE_ACCESS_KEY"]


def test_inactive_old_key_is_ignored():
    assert scan(snapshot(**key_user("2020-01-01", active=False))) == []


def test_port_range_0_65535_from_internet_is_flagged():
    sg = {"security_groups": [{"id": "sg-wide", "inbound": [
        {"protocol": "tcp", "from_port": 0, "to_port": 65535, "source": "0.0.0.0/0"}]}]}
    assert [f["rule_id"] for f in scan(snapshot(**sg))] == ["OPEN_INGRESS"]


def test_https_open_to_internet_is_not_flagged():
    sg = {"security_groups": [{"id": "sg-web", "inbound": [
        {"protocol": "tcp", "from_port": 443, "to_port": 443, "source": "0.0.0.0/0"}]}]}
    assert scan(snapshot(**sg)) == []


def test_stale_key_threshold_is_configurable():
    from app.engine import default_rule_config
    config = default_rule_config()
    config["STALE_ACCESS_KEY"]["params"]["max_age_days"] = 1000
    assert scan(load("t4_stale_key.json"), config) == []


def test_disabled_rule_finds_nothing():
    from app.engine import default_rule_config
    config = default_rule_config()
    config["PUBLIC_STORAGE"]["enabled"] = False
    assert scan(load("t1_public_storage.json"), config) == []


def test_access_key_id_is_masked_in_inventory():
    from app.engine import Snapshot, build_inventory
    text = json.dumps(build_inventory(Snapshot.model_validate(load("clean.json"))))
    assert "AKIAEXAMPLEDEPLOY01" not in text


# ---------------------------------------------------------------- input validation (FR-1)
def test_secret_field_in_input_is_rejected():
    from app.engine import Snapshot
    with pytest.raises(ValidationError) as e:
        Snapshot.model_validate(load("invalid_schema.json"))
    locations = [".".join(map(str, err["loc"])) for err in e.value.errors()]
    assert any("secret_access_key" in loc for loc in locations)
    assert "FAKE-SECRET" not in str([err["msg"] for err in e.value.errors()])


@pytest.mark.parametrize("bad", [
    {"account": "x", "captured_at": "2026-11-20"},                                         # no resources
    {"account": "x", "captured_at": "2999-01-01", "s3_buckets": [{"name": "b", "public_access": False, "encrypted": True}]},
    {"account": "x", "captured_at": "2026-11-20", "s3_buckets": [{"name": "b", "public_access": "no", "encrypted": True}]},
    {"account": "x", "captured_at": "2026-11-20", "s3_buckets": [{"name": "b", "public_access": False, "encrypted": True}] * 2},
    {"account": "<script>", "captured_at": "2026-11-20", "s3_buckets": [{"name": "b", "public_access": False, "encrypted": True}]},
], ids=["empty", "future-date", "string-bool", "duplicate-id", "html-in-name"])
def test_invalid_snapshots_are_rejected(bad):
    from app.engine import Snapshot
    with pytest.raises(ValidationError):
        Snapshot.model_validate(bad)
