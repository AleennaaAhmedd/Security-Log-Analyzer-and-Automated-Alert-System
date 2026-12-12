# test_rules.py - tests for rules R1 and R2 (positive, negative, boundary)
from datetime import datetime, timedelta

import pytest

from rules import rule_r1, rule_r2

START = datetime(2026, 3, 2, 10, 0, 0)
R1_CONFIG = {"threshold": 5, "window_seconds": 300, "high_multiplier": 2}
R2_CONFIG = {"failures_needed": 5, "window_seconds": 300}


def make_event(event_id, seconds, event_type, user="ali"):
    """Build one event. 'seconds' is the time after START."""
    return {
        "event_id": event_id,
        "timestamp": START + timedelta(seconds=seconds),
        "source": "auth_server",
        "event_type": event_type,
        "username": user,
        "source_ip": "203.0.113.10",
        "message": "test",
        "line_no": event_id + 1,
    }


def failures(count, gap, user="ali", first_id=1, first_second=0):
    """A list of 'count' failed logins, 'gap' seconds apart."""
    return [make_event(first_id + i, first_second + i * gap, "LOGIN_FAILED", user)
            for i in range(count)]


# ---------------- R1 ----------------

def test_r1_positive():
    alerts = rule_r1(failures(5, 10), R1_CONFIG)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["rule_id"] == "R1"
    assert alert["severity"] == "Medium"
    assert alert["affected_entity"] == "ali"
    assert alert["evidence_event_ids"] == [1, 2, 3, 4, 5]


def test_r1_negative_four_failures():
    assert rule_r1(failures(4, 10), R1_CONFIG) == []


@pytest.mark.parametrize("count, expected_alerts", [(4, 0), (5, 1), (6, 1)])
def test_r1_boundary_count(count, expected_alerts):
    assert len(rule_r1(failures(count, 10), R1_CONFIG)) == expected_alerts


def test_r1_boundary_window_exactly_300_seconds_is_inside():
    # 5 failures, 75 seconds apart: first to last = exactly 300 seconds
    assert len(rule_r1(failures(5, 75), R1_CONFIG)) == 1


def test_r1_boundary_window_301_seconds_is_outside():
    events = failures(4, 75)                                   # times 0, 75, 150, 225
    events.append(make_event(5, 301, "LOGIN_FAILED"))          # last one at 301
    assert rule_r1(events, R1_CONFIG) == []


def test_r1_severity_high_at_double_threshold():
    assert rule_r1(failures(9, 5), R1_CONFIG)[0]["severity"] == "Medium"
    assert rule_r1(failures(10, 5), R1_CONFIG)[0]["severity"] == "High"


def test_r1_slow_attack_is_missed():
    """Known limitation: 12 failures but 150 seconds apart are never 5 in 300 seconds."""
    assert rule_r1(failures(12, 150), R1_CONFIG) == []


def test_r1_users_are_not_mixed():
    events = failures(3, 10, user="ali") + failures(3, 10, user="sara", first_id=4)
    assert rule_r1(events, R1_CONFIG) == []


def test_r1_ignores_other_event_types():
    events = [make_event(i + 1, i * 10, "LOGIN_SUCCESS") for i in range(6)]
    assert rule_r1(events, R1_CONFIG) == []


def test_r1_threshold_comes_from_config():
    easy_config = {"threshold": 2, "window_seconds": 300, "high_multiplier": 2}
    assert len(rule_r1(failures(2, 10), easy_config)) == 1


# ---------------- R2 ----------------

def test_r2_positive():
    events = failures(5, 10) + [make_event(6, 60, "LOGIN_SUCCESS")]
    alerts = rule_r2(events, R2_CONFIG)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "R2"
    assert alerts[0]["severity"] == "High"
    assert alerts[0]["evidence_event_ids"] == [1, 2, 3, 4, 5, 6]


def test_r2_negative_four_failures():
    events = failures(4, 10) + [make_event(5, 60, "LOGIN_SUCCESS")]
    assert rule_r2(events, R2_CONFIG) == []


def test_r2_negative_success_before_failures():
    events = [make_event(1, 0, "LOGIN_SUCCESS")] + failures(5, 10, first_id=2, first_second=10)
    assert rule_r2(events, R2_CONFIG) == []


def test_r2_negative_failures_too_old():
    # failures at 0..40 seconds, success at 400 seconds: all failures are older than 300 s
    events = failures(5, 10) + [make_event(6, 400, "LOGIN_SUCCESS")]
    assert rule_r2(events, R2_CONFIG) == []


def test_r2_boundary_failure_exactly_300_seconds_before():
    # one failure exactly 300 s before the success still counts (needed = 1 for this test)
    config = {"failures_needed": 1, "window_seconds": 300}
    events = [make_event(1, 0, "LOGIN_FAILED"), make_event(2, 300, "LOGIN_SUCCESS")]
    assert len(rule_r2(events, config)) == 1


def test_r2_negative_different_user():
    events = failures(5, 10, user="ali") + [make_event(6, 60, "LOGIN_SUCCESS", user="sara")]
    assert rule_r2(events, R2_CONFIG) == []