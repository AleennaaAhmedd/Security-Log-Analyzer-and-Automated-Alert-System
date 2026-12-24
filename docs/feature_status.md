# Feature status (Version 3.0)

## Completed and tested (automated tests, 278 passing)
- Registration, e-mail verification (signed 3-day link), login, logout (POST only), password reset, password change, profile
- Password hashing (PBKDF2), login lock after repeated failures, same message for wrong user or password
- Per-user data isolation for runs, alerts, files, e-mail results, notifications, reports (404 for other users)
- Upload validation: extension, size limit, empty, binary (NUL), UTF-8, required CSV columns (`timestamp`, `event_type`)
- CSV and Linux auth.log analysis with rules R1-R7 (results equal v2: 19 alerts on sample CSV, 7 on sample auth.log)
- Alert fields, severities, status life cycle, filters, search, evidence, MITRE labels with explanations
- Sample dataset section (in-memory demo, nothing saved, separate demo reports)
- Analysis history with delete (database rows and stored file)
- Reports in PDF, CSV (formula-injection safe) and JSON
- In-app notifications; optional e-mail notification from the SERVICE address (`NOTIFY_BY_EMAIL=1`)
- Dashboard pages: Overview, Sample Dataset, Log Analyzer, Gmail Security, Security Alerts, MITRE ATT&CK, Reports, Analysis History, Account Settings
- Gmail OAuth flow logic (state check, PKCE, scope check, encrypted tokens, disconnect + revoke, expired/revoked token handling), tested with a mocked Google
- Gmail analysis (sender, wording, links, headers SPF/DKIM/DMARC from Authentication-Results, attachment names/types), tested with synthetic e-mails
- Security tests: CSRF, XSS escaping, SQL-injection strings, headers/CSP, no inline scripts, no hard-coded secrets, read-only Gmail client

## Implemented but NOT verified against the real service
- Login on Google's real consent page and the real Gmail API calls. Google was not reachable from the development environment, so this part was tested with mocks only. You must test it once with your own Google Cloud project (see `docs/gmail_setup.md`).
- Sending verification / reset / notification e-mails through a real SMTP server (console backend and in-memory test backend were tested).
- PostgreSQL (settings switch exists, all tests ran on SQLite).

## Not implemented (planned)
- URL / domain reputation lookup (a threat-intelligence service such as Google Safe Browsing). Links are only judged by heuristics and are never opened.
- Content scanning of attachments. Only file name, type and size are checked. Attachments are never downloaded.
- Deep analysis of the `Received` chain (the number of hops is read but not used).
- Production deployment (HTTPS server, static files server, PostgreSQL), two-factor authentication, account deletion page.
- Informational / Critical severities are used by the Gmail module only. The log rules keep the v1/v2 severities (High / Medium / Low).

## Behaviours to know
- Gmail apps in Google "Testing" mode: only listed test users can connect and refresh tokens expire after 7 days. The app then shows "Reconnect needed".
- Heuristic false positives are possible (for example a genuine mail with urgent wording from a mailing service).
