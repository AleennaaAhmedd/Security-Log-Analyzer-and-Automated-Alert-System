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

  ## Week 2 ([start date] to [end date])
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

Blockers: [write honestly, or "none"]

Next week:
- Write the parser (log_parser.py), rules R1 and R2, and their tests.