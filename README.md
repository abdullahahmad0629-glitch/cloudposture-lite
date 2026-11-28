# CloudPosture Lite

Offline auditor for AWS-style configuration snapshots (course project 16).

## Setup
Needs Python 3.11+.
```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload      # http://localhost:8000
pytest                             # run tests
```

## Who owns what
| Person | Role | Files |
|---|---|---|
| **Dawood** | Backend, data, authentication | `app/db.py`, `app/auth.py`, `app/audit.py`, `app/repository.py`, `app/routers/`, `app/main.py`, `scripts/seed_users.py` |
| **Saad** | Security engine, evaluation fixtures | `app/engine/`, `fixtures/` |
| **Husnain** | Frontend, reporting, integration | `static/` |
| **Abdullah** | Testing, security QA, docs, packaging | `tests/`, `docs/` |

Read `docs/CONTRACTS.md` first: it's how your code connects to everyone else's.
Find your tasks by searching for your name, e.g. `TODO(Saad)` (VS Code: Ctrl+Shift+F).

## Workflow
1. Never push straight to `main`. Make a branch: `git checkout -b saad/rules`.
2. Run `pytest` before pushing.
3. Open a pull request; one teammate reviews, then merge.
4. Want to change `docs/CONTRACTS.md`? Tell the whole team first.

## 2-day plan
- **Day 1 morning:** agree on CONTRACTS.md; everyone builds their own part.
- **Day 1 evening checkpoint:** log in → upload → scan → see findings, working end to end.
- **Day 2 morning:** fix bugs, finish tests T1–T5 and T-final, take screenshots.
- **Day 2 afternoon:** finish docs (threat model, test results, guides, report), rehearse the demo twice.
