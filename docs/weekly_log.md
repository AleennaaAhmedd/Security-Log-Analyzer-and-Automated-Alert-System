# Weekly Log

## Week 1 
Completed:
- Installed Python, VS Code and Git; created a virtual environment.
- Created the repository and the project folder structure.
- Inspected CSV, Linux auth.log and Windows event log formats; selected CSV.
- Created a small synthetic sample log (18 lines, 2 intentionally malformed).
- Wrote explore_log.py to read a CSV log and report accepted and rejected records.
- Wrote the project proposal (D1).

Decisions:
- Use synthetic CSV logs, SQLite storage, and a command-line interface.
- Keep the code simple: plain functions and dictionaries.

Blockers: [write honestly, or "none"]

Next week:
- Build the labelled dataset and data dictionary, draw the architecture diagram,
  write the rules specification, and start the literature matrix.

  ## Week 2 
Completed:
- Wrote data/generate_dataset.py and generated a reproducible synthetic dataset
  (408 events, 47 labelled test cases) plus a small malformed sample file.
- Wrote the data dictionary and the detection rules specification (R1 to R6).
- Created config/rules_config.json with the draft thresholds.
- Drew the system architecture diagram.
- Read and summarised 8 sources for the literature matrix.
- Drafted report Chapters 1 to 4 in Google Docs.

Decisions:
- Evaluation will be at test-case level (one user and one address per case).
- Three difficult cases were added on purpose (C041, C046, C047) to study false negatives and false positives.
- One alert per key for R1, R4 and R5 to avoid alert flooding.

Blockers: none

Next week:
- Write the parser (log_parser.py), rules R1 and R2, and their tests.

## Week 3 
Completed:
- Wrote src/log_parser.py: reads the CSV log, validates required fields and timestamps,
  normalizes records into dictionaries, and reports rejected rows with line number and reason.
- Wrote src/alerts.py (make_alert) and src/rules.py with a sliding-window helper and rules R1 and R2.
- Wrote 34 pytest tests: parser tests, R1 and R2 positive, negative and boundary tests,
  malformed-input tests, and an integration test on the dataset.
- Wrote src/demo_week3.py and saved the sample output in docs/sample_output_week3.txt.
- Drafted report Chapter 5 (implementation) and the first part of Chapter 6 (testing).

Decisions:
- Alerts and events are plain dictionaries to keep the code simple.
- Boundary tests are kept inside test_rules.py; malformed-input tests inside test_parser.py.
- A failure counts for R2 only if it happened strictly before the successful login.

Defects found and fixed: none

Blockers: Initially faced a powershwell execution policy restriction and missing pytest module in the virtual environment, which were resolved.

Next week:
- Add rules R3 to R6, alert IDs, SQLite storage, JSON export, and the command-line interface (main.py).

## Week 4 
Completed:
- Added rules R3, R4, R5 and R6 to src/rules.py, and run_all_rules to run all six rules.
- Added alert IDs (ALERT-0001 onwards) in src/alerts.py.
- Wrote src/storage.py: SQLite database (events, rejected and alerts tables), JSON export of alerts,
  and a summary read back from the database. All queries use parameters.
- Wrote src/main.py: command-line interface with --input, --config, --db and --json options,
  clear error messages, and a summary with counts by rule and severity and the processing time.
- Wrote src/show_alerts.py to list alerts and trace an alert to its evidence events and file lines.
- Wrote 39 new tests (R3 to R6, storage, end-to-end integration); all 73 tests pass.
- Drafted report Chapter 5 (rules R3 to R6, storage, interface) and extended Chapter 6.

Decisions:
- One alert per user or address for R1, R4 and R5; one alert per event for R3 and R6.
- Each run replaces the database so that the same input always gives the same stored result.
- The summary is read from the saved database, not from memory.

Defects found and fixed: none

Blockers: none

Next week:
- Write the evaluation module (precision, recall, F1, false-positive rate), run performance tests
  with different dataset sizes, add threshold sensitivity tests, and complete Chapter 6 and 7.

  ## Week 5 
Completed:
- Wrote src/evaluate.py: case-level confusion matrix, precision, recall, F1-score and
  false-positive rate for all rules together and for each rule; results are saved in docs/results.
- Wrote src/sensitivity.py: R1 results for different thresholds and time windows.
- Wrote src/run_performance.py: processing time for 1,000 to 100,000 generated records (3 runs each).
- Wrote dashboard/app.py with Streamlit; it only reads the saved database.
- Wrote 18 new tests (metrics, evaluation, sensitivity, log generator); all 91 tests pass.
- Wrote report Chapter 6 (results) and Chapter 7 (discussion) and the defect log.

Findings:
- Overall on the synthetic dataset: TP 15, FP 2, TN 29, FN 1.
- The missed case is the slow password guessing attack; the false alarms are the legitimate
  administrator action (R3) and the legitimate night login (R6).

Decisions:
- Metrics are calculated at case level; undefined metrics are shown as "undefined".
- Performance is measured with randomly generated logs, so it shows speed only, not detection quality.

Defects found and fixed: none

Blockers: none

Next week:
- Freeze the features, check the installation on a fresh clone, finish the report, prepare the demonstration and the viva.

## Week 6 - Final polish (v1.0)
- Feature freeze: no new code.
- Fresh clone test: cloned the repo into a new folder, installed, ran 91 tests and main.py.
- Final README, Chapter 8, References, Appendices A and B written.
- Defect log written from my notes.
- Tag D6-final.

## Week 7 - Version 2.0
- Added auth.log parser, R7, allowlist, MITRE labels, alert status, notifier, watch mode, new dashboard.
- 25 new tests, total 116 passed. CSV results unchanged (19 alerts).
- Tag D7-final.

## Version 3.0 (Phases 1 to 4)
- Phase 1: Django project, e-mail login, verification, login lock, password reset, ownership model.
- Phase 2: uploads and validation, engine glue (src/ unchanged), alerts, status, MITRE, history, in-memory sample dataset.
- Phase 3: Google OAuth (state, PKCE, read-only scope), encrypted tokens, Gmail detector, e-mail alerts.
- Phase 4: dashboard pages, reports (PDF/CSV/JSON), notifications, security tests.
- Tests: 278 passed (116 engine + 162 platform).