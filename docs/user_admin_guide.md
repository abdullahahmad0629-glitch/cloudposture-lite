# User and administrator guide  (OWNER: Abdullah)

CloudPosture Lite checks AWS-style configuration files for five security mistakes and explains each one it finds. It runs only on your own computer; nothing is sent to AWS or anywhere else.

## 1. Install and start (once per computer)
You need Python 3.11 or newer and Git.

```
git clone https://github.com/abdullahahmad0629-glitch/cloudposture-lite.git
cd cloudposture-lite
python -m venv .venv
.venv\Scripts\activate            (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt
python scripts/seed_users.py      creates admin / analyst / viewer and prints their passwords
uvicorn app.main:app --reload     then open http://localhost:8000
```

The passwords are printed once and saved to `data/dev_credentials.txt`. That file is git-ignored: never commit or share it. Lost a password? Run `python scripts/seed_users.py --reset` to issue new ones (this also signs those users out).

**Start fresh:** stop the server and delete the `data/` folder. All snapshots, scans and the audit log are removed; run the seed script again.

## 2. Roles
Each account has exactly one role. The server checks the role on every request; a hidden button is only a convenience.

| You can… | Admin | Analyst | Viewer |
|---|---|---|---|
| See snapshots, assets, scans and findings with evidence | ✓ | ✓ | ✓ |
| Upload snapshots, run scans | ✓ | ✓ | |
| Mark findings fixed, accept a risk, reopen | ✓ | ✓ | |
| Export a report | ✓ | ✓ | |
| Change rule settings | ✓ | | |
| Read and verify the audit log | ✓ | | |

Sessions end after 30 minutes or when you click **Log out**. Five wrong passwords in a minute locks that username out for the rest of the minute.

---

## 3. Analyst guide

### Upload a snapshot
1. Under **Import snapshot**, choose a `.json` file (max 1 MB). Sample files are in `fixtures/`.
2. Click **Upload**. On success you see the account name and the number of assets.

If it's refused, the message says why:

| Message code | Meaning | What to do |
|---|---|---|
| `UNSUPPORTED_FILE_TYPE` | not a `.json` file | export the snapshot as JSON |
| `FILE_TOO_LARGE` | over 1 MB | split the account into smaller snapshots |
| `MALFORMED_JSON` | the file isn't valid JSON | check it in a JSON validator |
| `INVALID_SNAPSHOT` | a field is missing, has the wrong type, or isn't allowed (e.g. a secret key) | the error lists which fields; fix and re-upload |
| `DUPLICATE_SNAPSHOT` | this exact content was already uploaded | use the existing snapshot |

### Review the asset inventory
Click **Assets** next to a snapshot to see every resource it contains: buckets, security groups, volumes, databases, IAM users and trails. Access key IDs are shown masked (`AKIA****OY01`).

### Run a scan
Click **Run scan**. The five rules check every asset; findings appear highest risk first, with the time the scan took.

| Rule | Flags | Severity |
|---|---|---|
| `PUBLIC_STORAGE` | a bucket anyone on the internet can read | critical |
| `OPEN_INGRESS` | SSH (22) or RDP (3389) open to `0.0.0.0/0` | high |
| `UNENCRYPTED_STORAGE` | a bucket, disk or database without encryption | medium |
| `STALE_ACCESS_KEY` | an active access key older than 90 days (on the snapshot's date) | high |
| `LOGGING_DISABLED` | CloudTrail off, or no trail at all | medium |

### Read the evidence
Click **Evidence** on a finding. You'll see the field, its actual value, the value expected, how the risk score was calculated, and the recommended fix. Use the **Severity** and **Status** filters to narrow the list.

### Decide on each finding
- **Mark fixed**: the problem has been corrected.
- **Accept risk**: the setting is intentional (e.g. a bucket that hosts a public website). You must write a reason of at least 10 characters and confirm. This is recorded with your name.
- **Reopen**: put it back to open.

### Compare and export
**Scan history** lists every scan. **Compare two scans** puts an older and a newer scan side by side, so you can see what changed. **Export report (JSON)** downloads a JSON report of one scan. Key IDs are masked and nothing secret is included, but the report still describes weaknesses: share it only with people who need it.

---

## 4. Viewer guide
You can browse everything analysts see (snapshots, assets, scan history, findings and evidence) but cannot upload, scan, change a finding, export or open admin pages. If you try, you get "You do not have permission to do this." and the attempt is recorded.

---

## 5. Administrator guide
Admins can do everything analysts can, plus the following.

### Change a rule setting
Under **Rule configuration**, each rule can be switched on or off, and two have settings:

| Rule | Setting | Default | Allowed |
|---|---|---|---|
| `STALE_ACCESS_KEY` | `max_age_days` | 90 | whole number 1–3650 |
| `OPEN_INGRESS` | `sensitive_ports` | `[22, 3389]` | list of port numbers 0–65535 |

Edit the value, click **Save**, and confirm. The server checks the value; if it's out of range the change is refused with `INVALID_RULE_CONFIG` and nothing is saved. Every change, accepted or refused, is logged with the old and new values. **Changes apply to new scans only**: re-run a scan to see the effect. Each scan stores the settings it used, so old results stay explainable.

### Read the audit log
**Audit log** shows the newest events first: time, who, role, action, target and outcome. Recorded actions:

| Action | When |
|---|---|
| `login` / `logout` | every sign-in (success, failure, rate-limited) and sign-out |
| `snapshot_import` | every upload: accepted, rejected or duplicate |
| `scan` | every scan |
| `finding_status_change` | mark fixed / accept risk / reopen, with the reason |
| `export` | every report download |
| `config_change` | every rule change, with before and after |
| `access_check` | someone tried something their role doesn't allow, or a CSRF check failed |
| `user_created` / `password_reset` | by the seed script |

Passwords are never logged; anything that looks like a secret is shown as `[REDACTED]`.

### Verify the audit log
Click **Verify hash chain**. "Chain valid" means no entry has been changed or removed since it was written. "Tampering detected at event #N" means event N (or one before it) was altered: treat the log after that point as untrustworthy and investigate who had access to the `data/` folder.

### Manage accounts
Accounts are created by `python scripts/seed_users.py`; `--reset` gives all three new passwords and ends their sessions. There is no sign-up page.

---

## 6. Troubleshooting

| Problem | Fix |
|---|---|
| "Please sign in." on every page | your session expired (30 min); sign in again |
| "Request could not be verified." | reload the page (it refreshes the CSRF token) |
| "Too many attempts." | wait a minute |
| "Rule validation is not available yet." (503) when saving a rule | the engine's validator isn't installed; update to the latest code |
| Server won't start: port in use | another copy is running; stop it or use `--port 8001` |
