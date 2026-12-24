# Security and test report (Version 3.0)

Command: `.\venv\Scripts\python.exe -m pytest -v`

| Area | Test file | Tests |
|---|---|---|
| Engine of v1/v2 (parsers, R1-R7, storage, evaluation) | tests/ | 116 |
| Phase 1: registration, verification, login, reset, sessions, protected pages | tests_web/test_phase1_accounts.py | 43 |
| Phase 2: upload validation, R1-R7 through the platform, alerts, MITRE, history, sample separation | tests_web/test_phase2_logs.py | 34 |
| Phase 3: Gmail OAuth (mocked), tokens, analysis, Gmail isolation | tests_web/test_phase3_gmail.py | 49 |
| Phase 4: isolation, reports, dashboard, CSRF, XSS, SQL injection, headers | tests_web/test_phase4_platform.py | 36 |
| **Total** | | **278** |

Results were produced on Django 6.1 and Django 5.2 (all passed).

## Security checks covered
- Passwords hashed; weak passwords refused; account lock after 5 failures; no hint whether an e-mail is registered
- Logout only by POST; open-redirect after login blocked; session cookie HttpOnly and SameSite
- Broken access control: second user gets 404 for runs, alerts, status changes, deletes, e-mail results, reports; anonymous users are redirected
- Uploads: wrong type, empty, oversized, binary, invalid UTF-8, missing columns, path-traversal names; stored under random names in the user's own folder; not served as static files
- XSS: script text in file names, log lines and e-mail subjects is escaped; no inline scripts or event handlers (CSP)
- SQL injection strings in filters do not change results
- CSRF enforced on every state-changing request
- CSV report cells starting with = + - @ are neutralised
- Gmail: state mismatch, missing state, reused state, state from another user's session, denied consent, missing read-only scope, failed code exchange are all refused; tokens stored encrypted; disconnect revokes and deletes; client code contains no send/delete/modify calls
- Secrets: none hard-coded; application refuses to start without `DJANGO_SECRET_KEY`

## Not covered by automated tests
Real Google consent and real Gmail API calls, real SMTP, PostgreSQL, browser-level tests on phones. Check these manually (see `docs/gmail_setup.md`).
