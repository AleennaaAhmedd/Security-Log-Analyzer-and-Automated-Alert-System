# Security Log Analyzer and Automated Alert System - Version 3.0

A multi-user web platform for security analysis:

1. **Security Log Analysis** - upload CSV or Linux `auth.log` files, run the rule-based engine (R1-R7), get alerts with evidence and MITRE ATT&CK context.
2. **Gmail Security Analysis** - connect Gmail with Google's official OAuth 2.0 (read-only) and check e-mails for phishing and suspicious signs.
3. **Sample Dataset** - the original preloaded dataset, available to everyone, always separate from personal data.

Author: Aleena (BS Cybersecurity, UMT Lahore), individual project.
History: v1.0 (command-line analyzer), v2.0 (auth.log, R7, MITRE, watch mode), v3.0 (this web platform).

## Feature status
See `docs/feature_status.md` for the honest list of completed, partly verified and planned features.

## Main features
- Registration, e-mail verification, login, logout, password reset, change password
- Passwords stored with Django's PBKDF2-SHA256 salted hashes; login lock after 5 failures
- Every record belongs to one user; every view checks ownership on the server (other users get 404)
- File upload validation (type, size, empty, binary, UTF-8, required CSV columns). Files are never executed
- Detection rules R1-R7 from `src/` (unchanged), alert lifecycle (New / Investigating / Resolved / False Positive)
- MITRE ATT&CK context labels (only where a technique really fits)
- Gmail: sender, wording, link, header (SPF/DKIM/DMARC) and attachment-name checks, explained risk classes
- Reports as PDF, CSV and JSON; in-app notifications; SOC-style dashboard
- 278 automated tests (116 older engine tests + 162 platform tests)

## Installation (Windows PowerShell, project root)
```
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
copy .env.example .env
```
Open `.env` and set at least `DJANGO_SECRET_KEY` to a long random text. Generate one with:
```
.\venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(50))"
```
Then create the database and start the server:
```
.\venv\Scripts\python.exe manage.py migrate
.\venv\Scripts\python.exe manage.py runserver
```
Open http://localhost:8000 . Register an account. In development the verification e-mail is printed in the terminal window of the server: copy the link into the browser.

Optional admin account: `.\venv\Scripts\python.exe manage.py createsuperuser` (admin page: /admin/).

## Run the tests
```
Run .\venv\Scripts\python.exe -m pytest -v from the project root. Do not keep a fresh-clone test folder inside the project; pytest.ini ignores fresh-test*
```

## Google Cloud setup for Gmail (needed only for the Gmail module)
See `docs/gmail_setup.md` (step by step).

## Project structure
```
manage.py, pytest.ini, requirements.txt, .env.example
secplatform/   settings, urls, security-headers middleware
accounts/      user model, registration, verification, login, password reset
analyzer/      uploads, validation, engine glue, alerts, MITRE, history, sample dataset
gmailsec/      OAuth, token encryption, Gmail client (read-only), detector, services
reports/       PDF / CSV / JSON report builders and downloads
dashboard/     overview page and notifications  (app.py = old Streamlit dashboard)
templates/, static/   HTML templates, CSS, Chart.js (stored locally, no CDN)
src/           detection engine of v1/v2 (parsers, rules R1-R7, MITRE, CLI tools)
data/, config/ sample datasets, rule settings
tests/         engine tests (v1/v2)      tests_web/   platform tests (v3)
```
The v1/v2 command-line tools still work, for example:
```
.\venv\Scripts\python.exe src\main.py --input data\sample_logs.csv
```

## Security notes
- Secrets only in `.env` (never committed). `.env.example` shows the names.
- CSRF protection on every form, output escaping against XSS, ORM queries against SQL injection.
- Content-Security-Policy: scripts only from this server; private pages are not cached.
- Gmail: read-only scope, state + PKCE, tokens encrypted at rest (Fernet), disconnect revokes and deletes tokens.
- The app never sends, deletes or changes e-mails, never opens links and never downloads attachments.

## Limitations
- Rule-based and heuristic only. A risk class is an estimate, not proof.
- Evaluated on synthetic data. Gmail checks were tested with synthetic e-mails.
- Runs with Django's development server in this project. For real deployment use a production server, HTTPS and PostgreSQL (see `docs/gmail_setup.md`, deployment notes).
- No URL reputation service is used (planned).

## Ethics
Only synthetic data is used in tests. Users analyse only their own files and mailbox, with their consent.
