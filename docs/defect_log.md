# Defect Log
This log was written at the end of Week 6 from my weekly notes, not day by day.

| ID | Where | Problem | How it was found | Fix | Status |
|---|---|---|---|---|---|
| D-01 | docs/sample_output_week3.txt | PowerShell `>` saved the file as UTF-16, so it looked broken in editors | Opened the file | Used `\| Out-File -Encoding utf8` | Fixed |
| D-02 | .gitignore | `.pytest_cache/` was not ignored and showed in `git status` | `git status` | Added `.pytest_cache/` | Fixed |
| D-03 | Week 3 report text | Report said `python -m pytest -v` but the real command is `.\venv\Scripts\python.exe -m pytest -v` | Re-reading the report | Corrected the report and README | Fixed |
| D-04 | dashboard/app.py | Streamlit warning: `use_container_width` is deprecated | Warning in the terminal | Removed the argument | Fixed |
Bare pytest collected the fresh-test clone folder, causing import mismatch errors." 
Fix: testpaths aur norecursedirs in pytest.ini. 
Status: Fixed.

## Known limitations (not defects)
- C041 low-and-slow attack is missed by R1 with the default 300-second window (false negative).
- C046 (approved IT admin) and C047 (night guard) cause false positives in R3 and R6.
