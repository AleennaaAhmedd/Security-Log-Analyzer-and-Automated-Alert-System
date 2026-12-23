# storage.py  (Week 4, extended in Week 7: MITRE columns, alert_key, alert status table)
# Purpose: save events, rejected rows and alerts in a SQLite database,
# export alerts to a JSON file, and read a summary back from the database.
# All SQL uses ? placeholders (parameters), never text pasted into the query.

import json
import os
import sqlite3
from datetime import datetime

from alerts import alert_key

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def make_folder_for(path):
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)


def save_to_database(db_path, events, rejected, alerts):
    """Create the tables again and save everything (a new run replaces the old one)."""
    make_folder_for(db_path)
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()

    for table in ["events", "rejected", "alerts"]:
        cur.execute("DROP TABLE IF EXISTS " + table)      # fixed names, not user input

    cur.execute("""CREATE TABLE events (
        event_id INTEGER PRIMARY KEY, timestamp TEXT, source TEXT, event_type TEXT,
        username TEXT, source_ip TEXT, message TEXT, line_no INTEGER)""")
    cur.execute("CREATE TABLE rejected (line_no INTEGER, reason TEXT)")
    cur.execute("""CREATE TABLE alerts (
        alert_id TEXT PRIMARY KEY, rule_id TEXT, rule_name TEXT, severity TEXT,
        timestamp TEXT, affected_entity TEXT, reason TEXT, evidence_event_ids TEXT,
        alert_key TEXT, mitre_id TEXT, mitre_name TEXT, tactic TEXT)""")
    # Week 7: this table is NOT dropped, so the analyst's work survives a new run
    cur.execute("""CREATE TABLE IF NOT EXISTS alert_status (
        alert_key TEXT PRIMARY KEY, status TEXT, note TEXT, updated TEXT)""")

    cur.executemany("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    [(e["event_id"], e["timestamp"].strftime(TIME_FORMAT), e["source"],
                      e["event_type"], e["username"], e["source_ip"], e["message"],
                      e["line_no"]) for e in events])
    cur.executemany("INSERT INTO rejected VALUES (?, ?)",
                    [(r["line_no"], r["reason"]) for r in rejected])
    cur.executemany("INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [(a["alert_id"], a["rule_id"], a["rule_name"], a["severity"],
                      a["timestamp"].strftime(TIME_FORMAT), a["affected_entity"],
                      a["reason"], ",".join(str(i) for i in a["evidence_event_ids"]),
                      alert_key(a), a.get("mitre_id", ""), a.get("mitre_name", ""),
                      a.get("tactic", "")) for a in alerts])
    conn.commit()
    conn.close()


def export_alerts_json(json_path, alerts):
    """Write the alerts to a JSON file."""
    make_folder_for(json_path)
    rows = []
    for alert in alerts:
        row = dict(alert)
        row["timestamp"] = alert["timestamp"].strftime(TIME_FORMAT)
        rows.append(row)
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=2)


def read_summary(db_path):
    """Read the counts back from the database."""
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    summary = {
        "events": cur.execute("SELECT COUNT(*) FROM events").fetchone()[0],
        "rejected": cur.execute("SELECT COUNT(*) FROM rejected").fetchone()[0],
        "alerts": cur.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
        "by_rule": dict(cur.execute(
            "SELECT rule_id, COUNT(*) FROM alerts GROUP BY rule_id ORDER BY rule_id").fetchall()),
        "by_severity": dict(cur.execute(
            "SELECT severity, COUNT(*) FROM alerts GROUP BY severity").fetchall()),
    }
    conn.close()
    return summary


# ---------------- Week 7: alert status (New / Investigating / Resolved / False Positive) ----------------

STATUSES = ["New", "Investigating", "Resolved", "False Positive"]


def set_status(db_path, key, status, note=""):
    """Save the analyst's decision for one alert (found by alert_key)."""
    if status not in STATUSES:
        raise ValueError("Status must be one of: " + ", ".join(STATUSES))
    conn = sqlite3.connect(db_path)
    conn.execute("""CREATE TABLE IF NOT EXISTS alert_status (
        alert_key TEXT PRIMARY KEY, status TEXT, note TEXT, updated TEXT)""")
    conn.execute("INSERT OR REPLACE INTO alert_status VALUES (?, ?, ?, ?)",
                 (key, status, note, datetime.now().strftime(TIME_FORMAT)))
    conn.commit()
    conn.close()


def get_statuses(db_path):
    """Return {alert_key: (status, note, updated)}."""
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute("SELECT alert_key, status, note, updated FROM alert_status").fetchall()
    except sqlite3.OperationalError:            # old database without the table
        rows = []
    conn.close()
    return {key: (status, note, updated) for key, status, note, updated in rows}
