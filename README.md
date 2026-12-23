# Security Log Analyzer and Automated Alert System

A rule-based Python tool that reads security logs, detects suspicious behaviour with six
detection rules, saves the alerts in SQLite and JSON, and measures its own accuracy on a
labelled test dataset.

Author: Aleena (BS Cybersecurity, UMT Lahore) - individual project

## Features
- CSV log parser with validation (bad rows are rejected with a reason, never crash the program)
- Six detection rules (R1-R6) with settings in `config/rules_config json`
- Alert IDs, severity (High / Medium / Low) and evidence events for every alert
- SQLite database + JSON export + command-line tools
- Evaluation: TP / FP / TN / FN, precision, recall, F1, false-positive rate
- Threshold sensitivity and performance tests
- Optional Streamlit dashboard
- 91 automated tests (pytest)

## Version 2.0 (Week 7)
- Linux auth.log support: `--format auth --year 2026`
- Rule R7: password spraying (one IP fails against many users)
- Allowlist: `--allowlist config/allowlist.json` (suppressed alerts are printed, not hidden)
- MITRE ATT&CK labels in alerts (context only)
- Alert life cycle: New / Investigating / Resolved / False Positive (`src/manage_alerts.py`)
- Notifications: `--notify` writes High alerts to output/notifications.log (optional e-mail)
- Near real-time: `src/watch.py` checks the log every N seconds and shows only new alerts
- Dashboard: `.\venv\Scripts\python.exe -m streamlit run dashboard\app.py`
- 116 automated tests

## Detection rules
| Rule | What it detects | Severity |
|---|---|---|
| R1 | Repeated failed logins for one user in a time window | Medium, High at 2x threshold |
| R2 | Successful login after repeated failures | High |
| R3 | Privileged account change | High |
| R4 | Unusual activity volume from one IP | Medium |
| R5 | Repeated access denied for one user | Low, Medium at 2x threshold |
| R6 | Successful login outside normal hours | Low |

## Installation (Windows PowerShell)
    python -m venv venv
    .\venv\Scripts\python.exe -m pip install -r requirements.txt

## Usage
    .\venv\Scripts\python.exe data\generate_dataset.py
    .\venv\Scripts\python.exe src\main.py --input data\sample_logs.csv
    .\venv\Scripts\python.exe src\show_alerts.py ALERT-0001
    .\venv\Scripts\python.exe src\evaluate.py
    .\venv\Scripts\python.exe src\sensitivity.py
    .\venv\Scripts\python.exe src\run_performance.py

## Run the tests
    .\venv\Scripts\python.exe -m pytest -v

## Results on the labelled dataset (408 events, 47 test cases)
- 19 alerts: R1=5, R2=2, R3=4, R4=2, R5=3, R6=3 (High 7, Medium 7, Low 5)
- TP 15, FP 2, TN 29, FN 1 -> precision 0.882, recall 0.938, F1 0.909, FPR 0.065
- One missed attack (C041, low-and-slow) and two false alarms (C046, C047) are explained in the report.

## Limitations
- Rule-based only: it finds what the rules describe, nothing else.
- Evaluated on synthetic data made by the author, not on real company traffic.
- CSV input only in this version; no live monitoring.
- MITRE ATT&CK is used as context in the report only.

## Ethics
Only synthetic data is used. No real personal data, no real attack tools.

## Project status
Version 1.0 complete (tag D6-final).