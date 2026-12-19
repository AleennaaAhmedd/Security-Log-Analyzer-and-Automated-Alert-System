# test_rules_more.py - tests for rules R3, R4, R5 and R6 (positive, negative, boundary)
from datetime import datetime, timedelta

import pytest

from rules import rule_r3, rule_r4, rule_r5, rule_r6

START = datetime(2026, 3, 2, 10, 0, 0)
R3_CONFIG = {"event_types": ["USER_CREATED", "ADDED_TO_ADMIN_GROUP", "PRIVILEGE_CHANGE"]}
R4_CONFIG = {"threshold": 50, "window_seconds": 60}
R5_CONFIG = {"threshold": 5, "window_seconds": 120, "medium_multiplier": 2}
R6_CONFIG = {"start_hour": 0, "end_hour": 5}


def make_event(event_id, seconds, event_type, user="ali", ip="203.0.113.10", start=START):
    """Build one event. 'seconds' is the time after 'start'."""
    return {
        "event_id": event_id,
        "timestamp": start + timedelta(seconds=seconds),
        "source": "test",
        "event_type": event_type,
        "username": user,
        "source_ip": ip,
        "message": "test",
        "line_no": event_id + 1,
    }


def many(count, gap, event_type, user="ali", ip="203.0.113.10"):
    return [make_event(i + 1, i * gap, event_type, user, ip) for i in range(count)]


# ---------------- R3 ----------------

@pytest.mark.parametrize("event_type", ["USER_CREATED", "ADDED_TO_ADMIN_GROUP", "PRIVILEGE_CHANGE"])
def test_r3_positive_for_each_event_type(event_type):
    alerts = rule_r3([make_event(1, 0, event_type)], R3_CONFIG)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "R3"
    assert alerts[0]["severity"] == "High"
    assert alerts[0]["evidence_event_ids"] == [1]


def test_r3_negative_normal_events():
    events = [make_event(1, 0, "LOGIN_SUCCESS"), make_event(2, 5, "LOGOUT")]
    assert rule_r3(events, R3_CONFIG) == []


def test_r3_each_event_gives_one_alert():
    events = [make_event(1, 0, "USER_CREATED"), make_event(2, 10, "PRIVILEGE_CHANGE")]
    assert len(rule_r3(events, R3_CONFIG)) == 2


def test_r3_missing_username_is_unknown():
    event = make_event(1, 0, "USER_CREATED", user=None)
    assert rule_r3([event], R3_CONFIG)[0]["affected_entity"] == "unknown"


# ---------------- R4 ----------------

def test_r4_positive():
    alerts = rule_r4(many(60, 0.5, "FILE_ACCESS"), R4_CONFIG)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "R4"
    assert alerts[0]["severity"] == "Medium"
    assert alerts[0]["affected_entity"] == "203.0.113.10"


@pytest.mark.parametrize("count, expected_alerts", [(49, 0), (50, 1), (51, 1)])
def test_r4_boundary_count(count, expected_alerts):
    assert len(rule_r4(many(count, 1, "FILE_ACCESS"), R4_CONFIG)) == expected_alerts


def test_r4_negative_events_too_spread_out():
    # 50 events but 2 seconds apart: no 60-second window contains 50 of them
    assert rule_r4(many(50, 2, "FILE_ACCESS"), R4_CONFIG) == []


def test_r4_addresses_are_not_mixed():
    events = many(30, 1, "FILE_ACCESS", ip="10.0.0.1") + \
        [make_event(100 + i, i, "FILE_ACCESS", ip="10.0.0.2") for i in range(30)]
    assert rule_r4(events, R4_CONFIG) == []


# ---------------- R5 ----------------

def test_r5_positive_low():
    alerts = rule_r5(many(5, 10, "ACCESS_DENIED"), R5_CONFIG)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "R5"
    assert alerts[0]["severity"] == "Low"


@pytest.mark.parametrize("count, expected_alerts", [(4, 0), (5, 1), (6, 1)])
def test_r5_boundary_count(count, expected_alerts):
    assert len(rule_r5(many(count, 10, "ACCESS_DENIED"), R5_CONFIG)) == expected_alerts


def test_r5_severity_medium_at_double_threshold():
    assert rule_r5(many(9, 5, "ACCESS_DENIED"), R5_CONFIG)[0]["severity"] == "Low"
    assert rule_r5(many(10, 5, "ACCESS_DENIED"), R5_CONFIG)[0]["severity"] == "Medium"


def test_r5_negative_too_spread_out():
    assert rule_r5(many(5, 60, "ACCESS_DENIED"), R5_CONFIG) == []


def test_r5_ignores_other_event_types():
    assert rule_r5(many(6, 10, "LOGIN_FAILED"), R5_CONFIG) == []


# ---------------- R6 ----------------

def test_r6_positive_at_night():
    event = make_event(1, 0, "LOGIN_SUCCESS", start=datetime(2026, 3, 2, 2, 30, 0))
    alerts = rule_r6([event], R6_CONFIG)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "R6"
    assert alerts[0]["severity"] == "Low"


def test_r6_negative_daytime():
    event = make_event(1, 0, "LOGIN_SUCCESS", start=datetime(2026, 3, 2, 14, 0, 0))
    assert rule_r6([event], R6_CONFIG) == []


@pytest.mark.parametrize("hour, minute, expected_alerts", [(0, 0, 1), (4, 59, 1), (5, 0, 0), (23, 59, 0)])
def test_r6_boundary_hours(hour, minute, expected_alerts):
    event = make_event(1, 0, "LOGIN_SUCCESS", start=datetime(2026, 3, 2, hour, minute, 0))
    assert len(rule_r6([event], R6_CONFIG)) == expected_alerts


def test_r6_ignores_failed_logins_at_night():
    event = make_event(1, 0, "LOGIN_FAILED", start=datetime(2026, 3, 2, 2, 0, 0))
    assert rule_r6([event], R6_CONFIG) == []