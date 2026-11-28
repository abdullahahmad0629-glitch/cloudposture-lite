"""Audit log unit tests: hash chain, redaction, tamper detection, append-only.  OWNER: Abdullah"""
import json
import sqlite3

import pytest

from app import audit


def rows(conn):
    return conn.execute("SELECT * FROM audit_events ORDER BY seq").fetchall()


def add(conn, n=1, **over):
    for i in range(n):
        kw = dict(actor="analyst1", role="analyst", action="scan", outcome="success",
                  target=f"snap{i}", details={"i": i})
        kw.update(over)
        audit.record(conn, **kw)
    conn.commit()


def test_empty_log_is_valid(conn):
    assert audit.verify_chain(conn) == {"valid": True, "broken_at_seq": None}


def test_first_row_chains_from_genesis(conn):
    add(conn)
    assert rows(conn)[0]["prev_hash"] == audit.GENESIS


def test_each_row_links_to_the_previous_hash(conn):
    add(conn, 3)
    r = rows(conn)
    assert r[1]["prev_hash"] == r[0]["hash"]
    assert r[2]["prev_hash"] == r[1]["hash"]
    assert audit.verify_chain(conn) == {"valid": True, "broken_at_seq": None}


def test_secrets_are_redacted_including_nested(conn):
    add(conn, details={"Password": "hunter2", "user": "bob",
                       "nested": {"csrf_token": "abc"}, "items": [{"secret": "xyz"}]})
    stored = json.loads(rows(conn)[0]["details_json"])
    assert stored == {"Password": "[REDACTED]", "user": "bob",
                      "nested": {"csrf_token": "[REDACTED]"}, "items": [{"secret": "[REDACTED]"}]}
    for value in ("hunter2", "abc", "xyz"):
        assert value not in rows(conn)[0]["details_json"]


def test_redact_does_not_change_the_callers_dict():
    original = {"password": "x"}
    audit.redact(original)
    assert original == {"password": "x"}


def test_actor_is_cut_to_64_characters(conn):
    add(conn, actor="x" * 500)
    assert len(rows(conn)[0]["actor"]) == 64


def test_missing_details_stored_as_empty(conn):
    add(conn, details=None)
    assert json.loads(rows(conn)[0]["details_json"]) == {}


def test_database_blocks_editing_and_deleting(conn):
    add(conn)
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("UPDATE audit_events SET outcome = 'denied'")
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("DELETE FROM audit_events")


@pytest.mark.parametrize("column,value", [
    ("outcome", "tampered"),
    ("actor", "someone-else"),
    ("details_json", '{"i": 999}'),
])
def test_tampering_is_detected_at_the_edited_row(conn, column, value):
    add(conn, 3)
    conn.execute("DROP TRIGGER audit_no_update")          # simulate an attacker with direct DB access
    conn.execute(f"UPDATE audit_events SET {column} = ? WHERE seq = 2", (value,))
    assert audit.verify_chain(conn) == {"valid": False, "broken_at_seq": 2}


def test_deleting_a_middle_row_is_detected(conn):
    add(conn, 3)
    conn.execute("DROP TRIGGER audit_no_delete")
    conn.execute("DELETE FROM audit_events WHERE seq = 2")
    assert audit.verify_chain(conn)["valid"] is False
