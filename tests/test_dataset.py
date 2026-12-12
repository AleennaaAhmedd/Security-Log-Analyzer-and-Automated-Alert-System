# test_dataset.py - integration test: parser + rules on the Week 2 dataset
import os

from log_parser import parse_log
from rules import rule_r1, rule_r2

R1_CONFIG = {"threshold": 5, "window_seconds": 300, "high_multiplier": 2}
R2_CONFIG = {"failures_needed": 5, "window_seconds": 300}


def load_events():
    root = os.path.join(os.path.dirname(__file__), "..")
    return parse_log(os.path.join(root, "data", "sample_logs.csv"))


def test_dataset_is_parsed_without_rejections():
    events, rejected = load_events()
    assert len(events) == 408
    assert len(rejected) == 0


def test_r1_finds_the_expected_users():
    events, rejected = load_events()
    users = {alert["affected_entity"] for alert in rule_r1(events, R1_CONFIG)}
    # users of the suspicious R1 cases in labels.csv (the slow attacker 'patient' is not expected)
    assert users == {"admin", "guest", "root", "ali", "farhan"}


def test_r2_finds_the_expected_users():
    events, rejected = load_events()
    users = {alert["affected_entity"] for alert in rule_r2(events, R2_CONFIG)}
    assert users == {"ali", "farhan"}


def test_no_alert_for_normal_or_below_threshold_users():
    events, rejected = load_events()
    alerts = rule_r1(events, R1_CONFIG) + rule_r2(events, R2_CONFIG)
    users = {alert["affected_entity"] for alert in alerts}
    for safe_user in ["sara", "waleed", "ayesha", "bushra"]:
        assert safe_user not in users


def test_same_input_gives_same_result():
    events, rejected = load_events()
    first = rule_r1(events, R1_CONFIG)
    second = rule_r1(events, R1_CONFIG)
    assert first == second