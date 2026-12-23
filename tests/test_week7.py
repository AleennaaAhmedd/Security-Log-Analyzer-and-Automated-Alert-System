# test_week7.py - tests for the Week 7 features
import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta

import pytest

from alerts import add_alert_ids, alert_key, make_alert
from allowlist import apply_allowlist
from auth_parser import parse_auth_log
from mitre import add_mitre
from notifier import notify, select_alerts
from pipeline import analyze, load_events
from rules import rule_r7
from storage import get_statuses, save_to_database, set_status

ROOT = os.path.join(os.path.dirname(__file__), "..")
CONFIG = json.load(open(os.path.join(ROOT, "config", "rules_config.json"), encoding="utf-8"))


def failed(event_id, seconds, user, ip="198.51.100.7"):
    return {"event_id": event_id, "timestamp": datetime(2026, 3, 2, 10, 0, 0) + timedelta(seconds=seconds),
            "source": "sshd", "event_type": "LOGIN_FAILED", "username": user,
            "source_ip": ip, "message": "x", "line_no": event_id}


def write_log(tmp_path, text):
    path = tmp_path / "auth.log"
    path.write_text(text, encoding="utf-8")
    return str(path)


# ---------- auth.log parser ----------

def test_auth_parser_reads_main_event_types(tmp_path):
    path = write_log(tmp_path, "\n".join([
        "Mar  2 01:15:00 h sshd[1]: Failed password for invalid user bob from 1.2.3.4 port 22 ssh2",
        "Mar  2 01:16:00 h sshd[1]: Accepted publickey for sara from 5.6.7.8 port 22 ssh2",
        "Mar  2 01:17:00 h useradd[2]: new user: name=eve, UID=1001, GID=1001",
        "Mar  2 01:18:00 h usermod[3]: add 'eve' to group 'sudo'",
        "Mar  2 01:19:00 h sudo[4]: intern : command not allowed ; TTY=pts/0",
        "Mar  2 01:20:00 h sshd[5]: pam_unix(sshd:session): session closed for user sara",
    ]))
    events, rejected = parse_auth_log(path, 2026)
    assert rejected == []
    assert [e["event_type"] for e in events] == [
        "LOGIN_FAILED", "LOGIN_SUCCESS", "USER_CREATED", "ADDED_TO_ADMIN_GROUP",
        "ACCESS_DENIED", "LOGOUT"]
    assert events[0]["username"] == "bob" and events[0]["source_ip"] == "1.2.3.4"
    assert events[0]["timestamp"] == datetime(2026, 3, 2, 1, 15, 0)


def test_auth_parser_skips_noise_and_rejects_garbage(tmp_path):
    path = write_log(tmp_path, "\n".join([
        "Mar  2 01:15:00 h CRON[1]: pam_unix(cron:session): session opened for user root",
        "Mar  2 01:15:01 h sshd[1]: Invalid user bob from 1.2.3.4 port 22",
        "garbage line",
        "Feb 30 01:15:00 h sshd[1]: Failed password for bob from 1.2.3.4 port 22 ssh2",
        "",
    ]))
    events, rejected = parse_auth_log(path, 2026)
    assert events == []                                   # noise is skipped, not an event
    assert [r["reason"] for r in rejected] == ["not a syslog line", "invalid date in line"]


def test_auth_parser_reads_iso_timestamps(tmp_path):
    path = write_log(tmp_path, "2026-03-02T01:15:00.123456+05:00 h sshd[1]: "
                               "Failed password for bob from 1.2.3.4 port 22 ssh2\n")
    events, _ = parse_auth_log(path)
    assert events[0]["timestamp"] == datetime(2026, 3, 2, 1, 15, 0)


def test_auth_parser_path_checks(tmp_path):
    with pytest.raises(ValueError):
        parse_auth_log(str(tmp_path / "x.csv"))
    with pytest.raises(FileNotFoundError):
        parse_auth_log(str(tmp_path / "missing.log"))


def test_unknown_format_is_an_error():
    with pytest.raises(ValueError):
        load_events("x.csv", "xml")


# ---------- R7 ----------

def test_r7_fires_on_many_users_from_one_ip():
    events = [failed(i, i * 10, "user%d" % i) for i in range(1, 5)]      # 4 users, 30 seconds
    alerts = rule_r7(events, {"distinct_users": 4, "window_seconds": 300})
    assert len(alerts) == 1 and alerts[0]["affected_entity"] == "198.51.100.7"
    assert alerts[0]["severity"] == "Medium"


def test_r7_does_not_fire_below_threshold_or_for_one_user():
    config = {"distinct_users": 4, "window_seconds": 300}
    assert rule_r7([failed(i, i * 10, "user%d" % i) for i in range(1, 4)], config) == []
    assert rule_r7([failed(i, i * 10, "same") for i in range(1, 10)], config) == []   # that is R1, not R7


def test_r7_window_and_high_severity():
    config = {"distinct_users": 4, "window_seconds": 60}
    slow = [failed(i, i * 100, "user%d" % i) for i in range(1, 6)]       # 100 seconds apart
    assert rule_r7(slow, config) == []
    fast = [failed(i, i, "user%d" % i) for i in range(1, 9)]             # 8 users
    assert rule_r7(fast, config)[0]["severity"] == "High"


def test_r7_is_optional_in_config():
    old_config = {k: v for k, v in CONFIG.items() if k != "R7"}
    events, _ = load_events(os.path.join(ROOT, "data", "sample_logs.csv"))
    alerts, _ = analyze(events, old_config)
    assert len(alerts) == 19


# ---------- baseline did not change ----------

def test_csv_results_are_unchanged_by_week7():
    events, _ = load_events(os.path.join(ROOT, "data", "sample_logs.csv"))
    alerts, suppressed = analyze(events, CONFIG)
    assert len(alerts) == 19 and suppressed == []
    assert not [a for a in alerts if a["rule_id"] == "R7"]


# ---------- allowlist ----------

def test_allowlist_suppresses_only_matching_alerts():
    events, _ = load_events(os.path.join(ROOT, "data", "sample_logs.csv"))
    allowlist = json.load(open(os.path.join(ROOT, "config", "allowlist.json"), encoding="utf-8"))
    alerts, suppressed = analyze(events, CONFIG, allowlist)
    assert len(alerts) == 17
    assert sorted((a["rule_id"], a["affected_entity"]) for a in suppressed) == [
        ("R3", "it_admin"), ("R6", "nightguard")]
    assert all("allowlist_reason" in a for a in suppressed)


def test_allowlist_wildcard_rule():
    alert = make_alert("R1", "x", "High", datetime(2026, 3, 2), "ali", "r", [failed(1, 0, "ali")])
    kept, suppressed = apply_allowlist([alert], [{"rule": "*", "entity": "ali"}])
    assert kept == [] and len(suppressed) == 1


# ---------- MITRE ----------

def test_mitre_labels():
    events, _ = load_events(os.path.join(ROOT, "data", "sample_auth.log"), "auth", 2026)
    alerts, _ = analyze(events, CONFIG)
    by_rule = {}
    for a in alerts:
        by_rule.setdefault(a["rule_id"], []).append(a)
    assert by_rule["R1"][0]["mitre_id"] == "T1110"
    assert by_rule["R7"][0]["mitre_id"] == "T1110.003"
    r3 = sorted(a["mitre_id"] for a in by_rule["R3"])
    assert r3 == ["T1098", "T1136"]
    assert by_rule["R5"][0]["mitre_id"] == ""            # no label on purpose


# ---------- sample auth.log end to end ----------

def test_sample_auth_log_gives_the_planned_alerts():
    events, rejected = load_events(os.path.join(ROOT, "data", "sample_auth.log"), "auth", 2026)
    alerts, _ = analyze(events, CONFIG)
    assert len(events) == 36 and len(rejected) == 1
    assert sorted(a["rule_id"] for a in alerts) == ["R1", "R2", "R3", "R3", "R5", "R6", "R7"]


# ---------- status life cycle ----------

def make_db(tmp_path):
    events, rejected = load_events(os.path.join(ROOT, "data", "sample_auth.log"), "auth", 2026)
    alerts, _ = analyze(events, CONFIG)
    db = str(tmp_path / "r.db")
    save_to_database(db, events, rejected, alerts)
    return db, events, rejected, alerts


def test_status_survives_a_new_run(tmp_path):
    db, events, rejected, alerts = make_db(tmp_path)
    key = alert_key(alerts[0])
    set_status(db, key, "Investigating", "checking")
    save_to_database(db, events, rejected, alerts)                 # a new run
    assert get_statuses(db)[key][:2] == ("Investigating", "checking")


def test_bad_status_is_refused(tmp_path):
    db, _, _, alerts = make_db(tmp_path)
    with pytest.raises(ValueError):
        set_status(db, alert_key(alerts[0]), "Banana")


def test_database_has_mitre_columns(tmp_path):
    db, *_ = make_db(tmp_path)
    conn = sqlite3.connect(db)
    row = conn.execute("SELECT mitre_id, tactic FROM alerts WHERE rule_id = 'R7'").fetchone()
    conn.close()
    assert row == ("T1110.003", "Credential Access")


# ---------- notifier ----------

def test_notify_writes_only_high_alerts(tmp_path, monkeypatch):
    for name in ["ALERT_SMTP_HOST", "ALERT_EMAIL_FROM", "ALERT_EMAIL_TO"]:
        monkeypatch.delenv(name, raising=False)
    _, _, _, alerts = make_db(tmp_path)
    log = str(tmp_path / "n.log")
    count = notify(alerts, "High", log)
    assert count == len(select_alerts(alerts, "High")) == 4
    lines = open(log, encoding="utf-8").read().splitlines()
    assert len(lines) == 4 and all("| High |" in line for line in lines)


def test_email_is_sent_when_configured(tmp_path, monkeypatch):
    sent = []

    class FakeSMTP:
        def __init__(self, host, port): sent.append(("connect", host, port))
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def starttls(self): sent.append("tls")
        def login(self, user, password): sent.append(("login", user))
        def send_message(self, message): sent.append(("mail", message["To"]))

    import notifier
    monkeypatch.setattr(notifier.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setenv("ALERT_SMTP_HOST", "smtp.example.com")
    monkeypatch.setenv("ALERT_EMAIL_FROM", "a@example.com")
    monkeypatch.setenv("ALERT_EMAIL_TO", "b@example.com")
    _, _, _, alerts = make_db(tmp_path)
    notify(alerts, "High", str(tmp_path / "n.log"))
    assert ("mail", "b@example.com") in sent and "tls" in sent


def test_email_failure_does_not_stop_the_tool(tmp_path, monkeypatch):
    import notifier

    def boom(alerts):
        raise OSError("no network")
    monkeypatch.setattr(notifier, "send_email", boom)
    _, _, _, alerts = make_db(tmp_path)
    assert notify(alerts, "High", str(tmp_path / "n.log")) == 4


# ---------- command line tools ----------

def run(*args):
    return subprocess.run([sys.executable] + list(args), cwd=ROOT, capture_output=True, text=True)


def test_main_with_auth_format_and_allowlist_flag(tmp_path):
    db, js = str(tmp_path / "a.db"), str(tmp_path / "a.json")
    done = run("src/main.py", "--input", "data/sample_auth.log", "--format", "auth", "--year", "2026",
               "--db", db, "--json", js, "--notify")
    assert done.returncode == 0 and "Alerts generated : 7" in done.stdout
    assert json.load(open(js, encoding="utf-8"))[0]["alert_id"] == "ALERT-0001"
    note_file = os.path.join(ROOT, "output", "notifications.log")
    assert os.path.isfile(note_file)
    os.remove(note_file)                                  # clean up the test file


def test_main_wrong_format_is_a_clean_error(tmp_path):
    done = run("src/main.py", "--input", "data/sample_logs.csv", "--format", "auth",
               "--db", str(tmp_path / "x.db"), "--json", str(tmp_path / "x.json"))
    assert done.returncode == 1 and "Error:" in done.stdout


def test_manage_alerts_changes_status(tmp_path):
    db, *_ = make_db(tmp_path)
    done = run("src/manage_alerts.py", "--db", db, "--id", "ALERT-0002", "--status", "Resolved", "--note", "ok")
    assert done.returncode == 0
    listing = run("src/manage_alerts.py", "--db", db, "--list", "--status", "Resolved").stdout
    assert "ALERT-0002" in listing and listing.count("\n") == 1
    assert run("src/manage_alerts.py", "--db", db, "--id", "ALERT-9999", "--status", "New").returncode == 1


def test_watch_reports_only_new_alerts(tmp_path):
    log = tmp_path / "live.log"
    text = open(os.path.join(ROOT, "data", "sample_auth.log"), encoding="utf-8").read().splitlines()
    log.write_text("\n".join(text[:20]) + "\n", encoding="utf-8")        # first part of the file
    import watch
    from types import SimpleNamespace
    args = SimpleNamespace(input=str(log), format="auth", year=2026,
                           db=str(tmp_path / "w.db"), json=str(tmp_path / "w.json"))
    seen = set()
    first = watch.check_once(args, CONFIG, None, seen)
    again = watch.check_once(args, CONFIG, None, seen)
    assert len(first) >= 1 and again == []                              # nothing new the 2nd time
    log.write_text("\n".join(text) + "\n", encoding="utf-8")            # the file grows
    later = watch.check_once(args, CONFIG, None, seen)
    assert later and not ({alert_key(a) for a in later} & {alert_key(a) for a in first})


def test_evaluate_allowlist_script_runs():
    done = run("src/evaluate_allowlist.py")
    assert done.returncode == 0
    assert "WITHOUT allowlist alerts=19  TP=15 FP=2 TN=29 FN=1" in done.stdout
    assert "WITH allowlist    alerts=17  TP=15 FP=0 TN=31 FN=1" in done.stdout
