# test_week5_tools.py - tests for the sensitivity and performance helpers
import json
import os

from evaluate import load_labels
from log_parser import parse_log
from run_performance import make_big_log
from sensitivity import try_setting

ROOT = os.path.join(os.path.dirname(__file__), "..")


def load_for_sensitivity():
    with open(os.path.join(ROOT, "config", "rules_config.json"), encoding="utf-8") as f:
        base = json.load(f)["R1"]
    labels = load_labels(os.path.join(ROOT, "data", "labels.csv"))
    events, rejected = parse_log(os.path.join(ROOT, "data", "sample_logs.csv"))
    return events, labels, base


def test_default_setting_matches_the_evaluation():
    events, labels, base = load_for_sensitivity()
    row = try_setting(events, labels, base)            # alerts, tp, fp, fn, tn, ...
    assert row[:5] == [5, 5, 0, 1, 41]


def test_lower_threshold_catches_more_but_adds_a_false_positive():
    events, labels, base = load_for_sensitivity()
    row = try_setting(events, labels, base, threshold=3)
    assert row[:5] == [7, 6, 1, 0, 40]


def test_higher_threshold_misses_more_cases():
    events, labels, base = load_for_sensitivity()
    row = try_setting(events, labels, base, threshold=8)
    assert row[1] == 1                                  # only 1 true positive left


def test_precision_is_shown_as_undefined_when_no_alert_is_raised():
    events, labels, base = load_for_sensitivity()
    row = try_setting(events, labels, base, threshold=13)
    assert row[0] == 0
    assert row[5] == "undefined"


def test_longer_window_detects_the_slow_attack():
    events, labels, base = load_for_sensitivity()
    row = try_setting(events, labels, base, window_seconds=600)
    assert row[1] == 6 and row[3] == 0                  # tp = 6, fn = 0


def test_generated_log_has_the_requested_size(tmp_path):
    path = str(tmp_path / "big.csv")
    make_big_log(path, 2000)
    events, rejected = parse_log(path)
    assert len(events) == 2000
    assert len(rejected) == 0


def test_generated_log_is_repeatable(tmp_path):
    first = str(tmp_path / "a.csv")
    second = str(tmp_path / "b.csv")
    make_big_log(first, 500)
    make_big_log(second, 500)
    with open(first, encoding="utf-8") as f1, open(second, encoding="utf-8") as f2:
        assert f1.read() == f2.read()