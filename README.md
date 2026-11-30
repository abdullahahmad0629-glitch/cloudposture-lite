# CloudPosture Lite

An offline security auditor for AWS-style cloud configuration snapshots (Information Security, project 16). Upload a JSON export of an account's settings; the app finds five common misconfigurations, explains each with evidence and a risk score, and tracks how each was handled. Login with three roles, server-side access control, and a tamper-evident audit log are built in.

No AWS account is needed: everything runs locally on synthetic sample data in `fixtures/`.

## Setup
Needs **Python 3.11+** and **Git**.

```
git clone https://github.com/abdullahahmad0629-glitch/cloudposture-lite.git
cd cloudposture-lite
python -m venv .venv
.venv\Scripts\activate                 (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt
python scripts/seed_users.py           creates admin / analyst / viewer, prints their passwords
uvicorn app.main:app --reload          then open http://localhost:8000
```

The seed script prints each password once and saves them to `data/dev_credentials.txt` (git-ignored; never commit it). Lost them? `python scripts/seed_users.py --reset`. To start over, stop the server and delete `data/`.

Run the tests: `pytest` · Show metrics: `python scripts/measure.py`

## What it checks

| Rule | Finds | Severity | Spec test |
|---|---|---|---|
| `PUBLIC_STORAGE` | storage bucket readable by anyone | critical | T1 |
| `OPEN_INGRESS` | SSH/RDP open to the whole internet | high | T2 |
| `UNENCRYPTED_STORAGE` | bucket, disk or database not encrypted | medium | T3 |
| `STALE_ACCESS_KEY` | active access key older than 90 days (admin-adjustable) | high | T4 |
| `LOGGING_DISABLED` | CloudTrail off or missing | medium | T5 |

## Results
- **107 / 107** automated tests pass.
- **5/5** rules proven, **0 false positives, 0 false negatives** on the sample fixtures, under 0.1 ms per scan.
- Full results, evidence and screenshots: [`docs/test_plan.md`](docs/test_plan.md).

## Architecture

```
Browser (static/)  →  API (app/routers/)  →  Security engine (app/engine/)  →  Repository (app/repository.py)  →  SQLite (data/)
 validated input       login, roles, CSRF,     schema → inventory →             parameterized SQL only
 explainable output    rate limits, errors     rules → scoring                  + audit log (app/audit.py)
```

| Folder / file | Purpose | Owner |
|---|---|---|
| `app/engine/` | snapshot schema, asset inventory, the five rules, risk scoring | Saad |
| `app/routers/snapshots.py` | upload, snapshot list, asset inventory | Saad |
| `app/db.py`, `app/repository.py` | tables and all SQL | Husnain |
| `app/auth.py`, `app/routers/auth_routes.py`, `app/main.py` | login, sessions, CSRF, roles, error handling, security headers | Husnain |
| `app/routers/scans.py` | scans, findings, status changes (export: Dawood) | Husnain |
| `static/`, `app/report.py` | web interface, sanitized report export | Dawood |
| `app/audit.py`, `app/routers/admin.py` | hash-chained audit log, admin endpoints | Abdullah |
| `tests/`, `scripts/`, `docs/` | tests, seed and metrics scripts, documentation | Abdullah |
| `fixtures/` | synthetic sample snapshots + expected results | Saad |

## Documentation

| Document | Contents |
|---|---|
| [`docs/final_report.pdf`](docs/final_report.pdf) | **the final report (PDF, with diagrams)**: problem, requirements, architecture, threats, controls, results |
| [`docs/final_report.md`](docs/final_report.md) | the same report as plain text |
| [`docs/user_admin_guide.md`](docs/user_admin_guide.md) | how to use the app as analyst, viewer and admin |
| [`docs/threat_model.md`](docs/threat_model.md) | data-flow diagram, trust boundaries, 18 threats → mitigations → tests |
| [`docs/test_plan.md`](docs/test_plan.md) | T1–T5 and T-final results, metrics, screenshots |
| [`docs/limitations_ethics.md`](docs/limitations_ethics.md) | limitations and ethical use |
| [`docs/CONTRACTS.md`](docs/CONTRACTS.md) | data formats, API and error codes shared between modules |

## Demo script (10–15 min)
Sign-in details are in `data/dev_credentials.txt` after running the seed script.

1. **Analyst:** sign in → upload `fixtures/clean.json` → **Run scan** → 0 findings (no false alarms).
2. Upload `fixtures/all_violations.json` → **Assets** (8 assets, key IDs masked) → **Run scan** → 6 findings, highest risk first.
3. Open **Evidence** on the critical finding: field, actual vs expected, score explanation, recommended fix.
4. **Accept risk** on one finding (reason + confirmation), **Mark fixed** on another, **Export report (JSON)**.
5. Upload `fixtures/malformed.json` → clear rejection; upload `clean.json` again → duplicate detected.
6. **Viewer:** sign in → read-only (no upload, no admin tabs). The server also blocks direct API calls (403).
7. **Admin:** **Audit log** shows the viewer's denied attempt → **Rules**: set `STALE_ACCESS_KEY` to `{"max_age_days":1000}` → rescan `t4_stale_key.json`: 1 → 0 findings; the change appears in the audit log with old and new values.
8. **Verify hash chain** → "Hash chain is intact". Restart the server: data is still there.

## Team workflow
Each change is made on its own branch and merged through a pull request (see the repository's PR history). Before pushing: `pytest`.
