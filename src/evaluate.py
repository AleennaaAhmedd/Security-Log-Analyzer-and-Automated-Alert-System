# evaluate.py  (Week 5)
# Purpose: compare the alerts with the expected labels (data/labels.csv) and calculate
# TP, FP, TN, FN, precision, recall, F1-score and false-positive rate.
# Unit of analysis: the TEST CASE (every case has its own username and IP address).
#   - a suspicious case with at least one alert      -> TP
#   - a suspicious case with no alert                -> FN
#   - a benign case with at least one alert          -> FP
#   - a benign case with no alert                    -> TN
# Run from the project root folder:  python src/evaluate.py

import csv
import json
import os

from alerts import add_alert_ids
from log_parser import parse_log
from rules import run_all_rules

LOG_FILE = "data/sample_logs.csv"
LABEL_FILE = "data/labels.csv"
CONFIG_FILE = "config/rules_config.json"
RESULT_FOLDER = "docs/results"
RULE_IDS = ["R1", "R2", "R3", "R4", "R5", "R6"]


def load_labels(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def expected_rules(label):
    """The expected rules of a case as a list, for example ["R1", "R2"]."""
    return [rule for rule in label["expected_rules"].split(";") if rule]


def alerts_for_case(label, alerts, rule_id=None):
    """Alerts that belong to a case: the alert entity is the case username or IP address."""
    entities = (label["username"], label["source_ip"])
    return [alert for alert in alerts
            if alert["affected_entity"] in entities
            and (rule_id is None or alert["rule_id"] == rule_id)]


def count_overall(labels, alerts):
    """Return (tp, fp, tn, fn) for all rules together."""
    tp = fp = tn = fn = 0
    for label in labels:
        suspicious = label["is_suspicious"] == "1"
        detected = len(alerts_for_case(label, alerts)) > 0
        if suspicious and detected:
            tp += 1
        elif suspicious and not detected:
            fn += 1
        elif not suspicious and detected:
            fp += 1
        else:
            tn += 1
    return tp, fp, tn, fn


def count_for_rule(labels, alerts, rule_id):
    """Return (tp, fp, tn, fn) for ONE rule: was this rule expected, and did it fire?"""
    tp = fp = tn = fn = 0
    for label in labels:
        expected = rule_id in expected_rules(label)
        fired = len(alerts_for_case(label, alerts, rule_id)) > 0
        if expected and fired:
            tp += 1
        elif expected and not fired:
            fn += 1
        elif not expected and fired:
            fp += 1
        else:
            tn += 1
    return tp, fp, tn, fn


def divide(top, bottom):
    """Division that returns None (undefined) when the bottom is zero."""
    if bottom == 0:
        return None
    return top / bottom


def calculate_metrics(tp, fp, tn, fn):
    precision = divide(tp, tp + fp)
    recall = divide(tp, tp + fn)
    if precision is None or recall is None:
        f1 = None
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)
    fpr = divide(fp, fp + tn)
    return {"precision": precision, "recall": recall, "f1": f1, "fpr": fpr}


def show(value):
    """Text for a metric. None is shown as 'undefined', never as 0."""
    if value is None:
        return "undefined"
    return "%.3f" % value


def analyze(log_path, config):
    """Run the parser and all rules. Return (events, rejected, alerts)."""
    events, rejected = parse_log(log_path)
    alerts = add_alert_ids(run_all_rules(events, config))
    return events, rejected, alerts


def write_csv(path, header, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(header)
        writer.writerows(rows)


def main():
    with open(CONFIG_FILE, encoding="utf-8") as f:
        config = json.load(f)
    labels = load_labels(LABEL_FILE)
    events, rejected, alerts = analyze(LOG_FILE, config)

    # ---------- overall ----------
    tp, fp, tn, fn = count_overall(labels, alerts)
    m = calculate_metrics(tp, fp, tn, fn)
    suspicious = sum(1 for label in labels if label["is_suspicious"] == "1")
    print("===== OVERALL EVALUATION (case level) =====")
    print("Events: %d | Alerts: %d | Cases: %d (suspicious %d, benign %d)"
          % (len(events), len(alerts), len(labels), suspicious, len(labels) - suspicious))
    print()
    print("Confusion matrix:")
    print("                      alert    no alert")
    print("  suspicious case    TP=%-4d   FN=%-4d" % (tp, fn))
    print("  benign case        FP=%-4d   TN=%-4d" % (fp, tn))
    print()
    print("Precision          :", show(m["precision"]))
    print("Recall             :", show(m["recall"]))
    print("F1-score           :", show(m["f1"]))
    print("False-positive rate:", show(m["fpr"]))
    write_csv(RESULT_FOLDER + "/evaluation_overall.csv",
              ["tp", "fp", "tn", "fn", "precision", "recall", "f1", "false_positive_rate"],
              [[tp, fp, tn, fn, show(m["precision"]), show(m["recall"]),
                show(m["f1"]), show(m["fpr"])]])

    # ---------- per rule ----------
    print()
    print("===== PER-RULE EVALUATION (a rule is 'expected' if it is listed in labels.csv) =====")
    print("%-4s %8s %7s %4s %4s %4s %4s %10s %8s %8s %8s"
          % ("Rule", "Expected", "Flagged", "TP", "FP", "FN", "TN", "Precision", "Recall", "F1", "FPR"))
    rule_rows = []
    for rule_id in RULE_IDS:
        r_tp, r_fp, r_tn, r_fn = count_for_rule(labels, alerts, rule_id)
        rm = calculate_metrics(r_tp, r_fp, r_tn, r_fn)
        print("%-4s %8d %7d %4d %4d %4d %4d %10s %8s %8s %8s"
              % (rule_id, r_tp + r_fn, r_tp + r_fp, r_tp, r_fp, r_fn, r_tn,
                 show(rm["precision"]), show(rm["recall"]), show(rm["f1"]), show(rm["fpr"])))
        rule_rows.append([rule_id, r_tp + r_fn, r_tp + r_fp, r_tp, r_fp, r_fn, r_tn,
                          show(rm["precision"]), show(rm["recall"]), show(rm["f1"]), show(rm["fpr"])])
    write_csv(RESULT_FOLDER + "/evaluation_per_rule.csv",
              ["rule", "expected_cases", "flagged_cases", "tp", "fp", "fn", "tn",
               "precision", "recall", "f1", "false_positive_rate"], rule_rows)

    # ---------- case table ----------
    case_rows = []
    missed = []
    false_alarms = []
    same = 0
    for label in labels:
        fired = sorted({alert["rule_id"] for alert in alerts_for_case(label, alerts)})
        suspicious_case = label["is_suspicious"] == "1"
        if suspicious_case and fired:
            outcome = "TP"
        elif suspicious_case:
            outcome = "FN"
            missed.append(label)
        elif fired:
            outcome = "FP"
            false_alarms.append((label, fired))
        else:
            outcome = "TN"
        if sorted(expected_rules(label)) == fired:
            same += 1
        case_rows.append([label["case_id"], label["description"], label["is_suspicious"],
                          label["expected_rules"], ";".join(fired), outcome])
    write_csv(RESULT_FOLDER + "/evaluation_cases.csv",
              ["case_id", "description", "is_suspicious", "expected_rules", "fired_rules", "outcome"],
              case_rows)

    print()
    print("Cases where the fired rules are exactly the expected rules: %d of %d" % (same, len(labels)))
    print()
    print("===== MISSED SUSPICIOUS CASES (false negatives) =====")
    for label in missed:
        print(" ", label["case_id"], "-", label["description"], "(expected", label["expected_rules"] + ")")
    print()
    print("===== FALSE ALARMS (false positives) =====")
    for label, fired in false_alarms:
        print(" ", label["case_id"], "-", label["description"], "(fired", ";".join(fired) + ")")
    print()
    print("Result files written to", RESULT_FOLDER)


if __name__ == "__main__":
    main()