# test_storage.py - tests for alert IDs, the SQLite database and the JSON export
import json
import sqlite3
from datetime import datetime

from alerts import add_alert_ids, make_alert
from storage import export_alerts_json, read_summary, save_to_database


def sample_event(event_id):
    return {"event_id": event_id, "timestamp": datetime(2026, 3, 2, 10, 0, event_id),
            "source": "auth_server", "event_type": "LOGIN_FAILED", "username": "ali",
            "source_ip": "203.0.113.10", "message": "Wrong password", "line_no": event_id + 1}


def sample_alerts():
    events = [sample_event(i) for i in range(1, 4)]
    later = make_alert("R2", "Successful login after failures", "High",
                       datetime(2026, 3, 2, 10, 5, 0), "ali", "reason two", events)
    earlier = make_alert("R1", "Repeated failed logins", "Medium",
                         datetime(2026, 3, 2, 10, 1, 0), "ali", "reason one", events)
    return events, [later, earlier]          # not in time order on purpose


def test_alert_ids_follow_time_order():
    events, alerts = sample_alerts()
    add_alert_ids(alerts)
    assert alerts[0]["alert_id"] == "ALERT-0001"
    assert alerts[0]["rule_id"] == "R1"          # the earlier alert comes first
    assert alerts[1]["alert_id"] == "ALERT-0002"


def test_database_contains_saved_data(tmp_path):
    events, alerts = sample_alerts()
    add_alert_ids(alerts)
    db_path = str(tmp_path / "test.db")
    save_to_database(db_path, events, [{"line_no": 9, "reason": "bad row"}], alerts)

    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 3
    assert conn.execute("SELECT COUNT(*) FROM rejected").fetchone()[0] == 1
    row = conn.execute("SELECT rule_id, severity, evidence_event_ids FROM alerts "
                       "WHERE alert_id = ?", ("ALERT-0001",)).fetchone()
    conn.close()
    assert row == ("R1", "Medium", "1,2,3")


def test_summary_is_read_from_database(tmp_path):
    events, alerts = sample_alerts()
    add_alert_ids(alerts)
    db_path = str(tmp_path / "test.db")
    save_to_database(db_path, events, [], alerts)
    summary = read_summary(db_path)
    assert summary["events"] == 3
    assert summary["rejected"] == 0
    assert summary["alerts"] == 2
    assert summary["by_rule"] == {"R1": 1, "R2": 1}
    assert summary["by_severity"] == {"High": 1, "Medium": 1}


def test_saving_twice_replaces_old_data(tmp_path):
    events, alerts = sample_alerts()
    add_alert_ids(alerts)
    db_path = str(tmp_path / "test.db")
    save_to_database(db_path, events, [], alerts)
    save_to_database(db_path, events, [], alerts)
    assert read_summary(db_path)["alerts"] == 2       # not 4


def test_json_export(tmp_path):
    events, alerts = sample_alerts()
    add_alert_ids(alerts)
    json_path = str(tmp_path / "alerts.json")
    export_alerts_json(json_path, alerts)
    with open(json_path, encoding="utf-8") as f:
        data = json.load(f)
    assert len(data) == 2
    assert data[0]["alert_id"] == "ALERT-0001"
    assert data[0]["timestamp"] == "2026-03-02 10:01:00"
    assert data[0]["evidence_event_ids"] == [1, 2, 3]


def test_database_folder_is_created(tmp_path):
    events, alerts = sample_alerts()
    add_alert_ids(alerts)
    db_path = str(tmp_path / "new_folder" / "test.db")
    save_to_database(db_path, events, [], alerts)
    assert read_summary(db_path)["events"] == 3