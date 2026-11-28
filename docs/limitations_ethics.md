# Limitations and ethics statement  (OWNER: Abdullah)

## Limitations

### Scope of detection
- **Five rules only.** The tool checks public storage, internet-exposed admin ports, missing encryption, stale access keys and disabled CloudTrail. A snapshot with zero findings means "none of these five problems", **not** "this account is secure". Real posture tools check hundreds of controls (IAM policies, MFA, network ACLs, key policies, etc.).
- **Simplified input format.** Snapshots use our own JSON shape (`docs/CONTRACTS.md`), not raw AWS API output. Real exports would need a converter, and fields we don't model are rejected rather than checked.
- **Point-in-time view.** A snapshot is one moment. Ages (e.g. stale keys) are measured from the snapshot's `captured_at` date so results are reproducible, which means an old snapshot won't show keys that have aged since.
- **Rule-based, not adaptive.** Findings come from fixed, explainable rules and thresholds. This makes every decision traceable, but the tool can't spot unusual patterns it has no rule for.
- **Simple risk score.** Score = severity weight plus a bonus for internet exposure. It doesn't consider data sensitivity, compensating controls or business context; analysts must judge that, which is why "accept risk" exists.
- **Synthetic data only.** All evaluation uses the sample files in `fixtures/`. Accuracy figures (false positives / negatives) describe those files, not real-world accounts.

### Security limits of the app itself
- **Database not encrypted at rest.** Anyone with read access to `data/cloudposture.db` can see snapshot contents, findings and the audit log. Passwords and session tokens are hashed, and key IDs are masked, but infrastructure details are stored in plain text.
- **Audit chain can be rebuilt by someone with full disk access.** Editing one entry is detected, but an attacker who can write the database could recompute every hash. A stronger design would publish or sign the latest hash outside the database.
- **In-memory rate limits.** Login and upload limits reset when the server restarts.
- **Local HTTP only.** Cookies aren't marked `Secure` because the demo runs on `http://localhost`. Running it on a network requires HTTPS and `CPL_COOKIE_SECURE=1`.
- **No MFA, password change or account management screen.** Accounts are created by a script with random passwords.
- **Single process, single machine.** Not designed for concurrent multi-user or production hosting (which is out of scope for the project).

## Ethics

### Intended use
CloudPosture Lite is a **defensive** tool for finding and fixing weaknesses in configurations you are responsible for. It is a course project and is not a substitute for a professional security assessment.

### Authorization
Only analyse snapshots of accounts you own or have **written permission** to assess. A configuration export reveals exactly where an organisation is weak; using one without permission can be unlawful and harmful. The tool never connects to AWS or any external system: it reads only files you give it, and the project used synthetic data only.

### Handling sensitive data
- **Minimise what you collect.** The schema rejects secrets such as `secret_access_key`, and the raw upload is not stored. Don't try to work around this by renaming fields.
- **Treat findings and reports as confidential.** Even with masked key IDs, a report is a list of exploitable weaknesses. Share it only with people who need it to fix them, and delete it when no longer needed.
- **Protect the credentials file.** `data/dev_credentials.txt` holds the demo passwords; never commit, email or screenshot it.

### Responsible disclosure
If you find a real misconfiguration in an account you were authorised to assess, report it privately to the owner with the evidence and recommended fix, and give them time to correct it before discussing it anywhere else.

### Accountability and fairness
- Every action is recorded with the user's name. This supports accountability, but it is also monitoring of the people who use the tool; users should be told that their actions are logged (this guide does so).
- "Accept risk" decisions require a written reason, so that risks are accepted deliberately and visibly rather than ignored.
- Findings describe configurations, not people. Use them to fix systems, not to blame individuals.

### Honesty about results
Report the tool's limits alongside its results: a clean scan covers only the five rules, and accuracy figures come from synthetic test files. Every claim in our report links to a test, screenshot, log excerpt or measurement.
