"""Shared test helpers.  OWNER: Abdullah

Suggested fixtures: a `client` that uses a temporary database (set CPL_DB_PATH to a
tmp_path file) with one admin/analyst/viewer user, and a login(client, role) helper.
"""
import json
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
EXPECTED = {k: v for k, v in json.loads((FIXTURES / "expected.json").read_text()).items()
            if not k.startswith("_")}
