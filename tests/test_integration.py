# test_integration.py - runs the whole program (main.py) like a user would
import json
import os
import sqlite3
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(__file__), "..")
MAIN = os.path.join(ROOT, "src", "main.py")
LOG = os.path.join(ROOT, "data", "sample_logs.csv")
MALFORMED = os.path.join(ROOT, "data", "malformed_sample.csv")


def run_main(input_file, db_path, json_path):
    """Run main.py and return the finished process."""
    return subprocess.run(
        [sys.executable, MAIN, "--input", input_file, "--db", str(db_path), "--json", str(json_path)],
        cwd=ROOT, capture_output=True, text=True)


def test_full_run_creates_database_and_json(tmp_path):
    result = run_main(LOG, tmp_path / "r.db", tmp_path / "a.json")
    assert result.returncode == 0
    assert "Events processed : 408" in result.stdout
    assert (tmp_path / "r.db").exists()
    assert (tmp_path / "a.json").exists()


def test_alert_counts_by_rule_on_dataset(tmp_path):
    run_main(LOG, tmp_path / "r.db", tmp_path / "a.json")
    conn = sqlite3.connect(str(tmp_path / "r.db"))
    counts = dict(conn.execute("SELECT rule_id, COUNT(*) FROM alerts GROUP BY rule_id").fetchall())
    conn.close()
    # expected from the suspicious cases of labels.csv (plus two legitimate cases that R3 and R6 flag)
    assert counts == {"R1": 5, "R2": 2, "R3": 4, "R4": 2, "R5": 3, "R6": 3}


def test_summary_counts_are_consistent(tmp_path):
    run_main(LOG, tmp_path / "r.db", tmp_path / "a.json")
    with open(str(tmp_path / "a.json"), encoding="utf-8") as f:
        data = json.load(f)
    conn = sqlite3.connect(str(tmp_path / "r.db"))
    in_database = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    conn.close()
    assert len(data) == in_database == 19


def test_every_alert_has_evidence_and_severity(tmp_path):
    run_main(LOG, tmp_path / "r.db", tmp_path / "a.json")
    with open(str(tmp_path / "a.json"), encoding="utf-8") as f:
        data = json.load(f)
    for alert in data:
        assert alert["severity"] in ("Low", "Medium", "High")
        assert len(alert["evidence_event_ids"]) >= 1
        assert alert["reason"] != ""
        assert alert["alert_id"].startswith("ALERT-")


def test_malformed_input_does_not_crash(tmp_path):
    result = run_main(MALFORMED, tmp_path / "r.db", tmp_path / "a.json")
    assert result.returncode == 0
    assert "Rows rejected    : 4" in result.stdout


def test_missing_input_file_gives_clear_error(tmp_path):
    result = run_main(os.path.join(ROOT, "data", "no_such_file.csv"), tmp_path / "r.db", tmp_path / "a.json")
    assert result.returncode == 1
    assert "Error" in result.stdout


def test_same_input_gives_same_alerts(tmp_path):
    run_main(LOG, tmp_path / "r1.db", tmp_path / "a1.json")
    run_main(LOG, tmp_path / "r2.db", tmp_path / "a2.json")
    with open(str(tmp_path / "a1.json"), encoding="utf-8") as f1:
        first = f1.read()
    with open(str(tmp_path / "a2.json"), encoding="utf-8") as f2:
        second = f2.read()
    assert first == second