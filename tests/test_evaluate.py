# test_evaluate.py - tests for the metric calculations and the evaluation on the dataset
import json
import os

import pytest

from evaluate import (alerts_for_case, analyze, calculate_metrics, count_for_rule,
                      count_overall, load_labels, show)

ROOT = os.path.join(os.path.dirname(__file__), "..")


def load_everything():
    with open(os.path.join(ROOT, "config", "rules_config.json"), encoding="utf-8") as f:
        config = json.load(f)
    labels = load_labels(os.path.join(ROOT, "data", "labels.csv"))
    events, rejected, alerts = analyze(os.path.join(ROOT, "data", "sample_logs.csv"), config)
    return labels, alerts


# ---------- metric formulas ----------

def test_metrics_with_known_numbers():
    m = calculate_metrics(tp=15, fp=2, tn=29, fn=1)
    assert m["precision"] == pytest.approx(15 / 17)
    assert m["recall"] == pytest.approx(15 / 16)
    assert m["f1"] == pytest.approx(2 * (15 / 17) * (15 / 16) / ((15 / 17) + (15 / 16)))
    assert m["fpr"] == pytest.approx(2 / 31)


def test_precision_is_undefined_when_nothing_is_flagged():
    m = calculate_metrics(tp=0, fp=0, tn=10, fn=3)
    assert m["precision"] is None
    assert m["f1"] is None
    assert m["recall"] == 0.0


def test_recall_is_undefined_when_there_are_no_suspicious_cases():
    m = calculate_metrics(tp=0, fp=2, tn=8, fn=0)
    assert m["recall"] is None
    assert m["f1"] is None


def test_false_positive_rate_is_undefined_without_benign_cases():
    assert calculate_metrics(tp=3, fp=0, tn=0, fn=1)["fpr"] is None


def test_f1_is_zero_when_nothing_is_detected_correctly():
    m = calculate_metrics(tp=0, fp=2, tn=5, fn=3)
    assert m["f1"] == 0.0


def test_undefined_is_shown_as_text_not_zero():
    assert show(None) == "undefined"
    assert show(0.0) == "0.000"
    assert show(0.8823) == "0.882"


# ---------- counting on small handmade examples ----------

LABELS = [
    {"case_id": "C1", "is_suspicious": "1", "expected_rules": "R1", "username": "a", "source_ip": "1.1.1.1"},
    {"case_id": "C2", "is_suspicious": "1", "expected_rules": "R1", "username": "b", "source_ip": "1.1.1.2"},
    {"case_id": "C3", "is_suspicious": "0", "expected_rules": "", "username": "c", "source_ip": "1.1.1.3"},
    {"case_id": "C4", "is_suspicious": "0", "expected_rules": "", "username": "d", "source_ip": "1.1.1.4"},
]
ALERTS = [
    {"rule_id": "R1", "affected_entity": "a"},          # detects C1 (TP)
    {"rule_id": "R4", "affected_entity": "1.1.1.3"},    # flags C3 by its IP address (FP)
]


def test_count_overall_small_example():
    assert count_overall(LABELS, ALERTS) == (1, 1, 1, 1)      # tp, fp, tn, fn


def test_count_for_rule_small_example():
    assert count_for_rule(LABELS, ALERTS, "R1") == (1, 0, 2, 1)
    assert count_for_rule(LABELS, ALERTS, "R4") == (0, 1, 3, 0)


def test_alerts_are_matched_by_username_or_ip():
    assert len(alerts_for_case(LABELS[0], ALERTS)) == 1
    assert len(alerts_for_case(LABELS[2], ALERTS)) == 1
    assert alerts_for_case(LABELS[1], ALERTS) == []


# ---------- evaluation of the real dataset ----------

def test_overall_counts_on_dataset():
    labels, alerts = load_everything()
    assert count_overall(labels, alerts) == (15, 2, 29, 1)


def test_per_rule_counts_on_dataset():
    labels, alerts = load_everything()
    assert count_for_rule(labels, alerts, "R1") == (5, 0, 41, 1)   # the slow attack is missed
    assert count_for_rule(labels, alerts, "R2") == (2, 0, 45, 0)
    assert count_for_rule(labels, alerts, "R3") == (3, 1, 43, 0)   # legitimate admin flagged
    assert count_for_rule(labels, alerts, "R4") == (2, 0, 45, 0)
    assert count_for_rule(labels, alerts, "R5") == (3, 0, 44, 0)
    assert count_for_rule(labels, alerts, "R6") == (2, 1, 44, 0)   # legitimate night login flagged