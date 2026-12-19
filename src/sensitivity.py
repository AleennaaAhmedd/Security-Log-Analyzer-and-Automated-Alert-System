# sensitivity.py  (Week 5)
# Purpose: see how the R1 results change when the threshold N or the window T changes.
# Run from the project root folder:  python src/sensitivity.py

import json

from evaluate import (CONFIG_FILE, LABEL_FILE, LOG_FILE, RESULT_FOLDER, calculate_metrics,
                      count_for_rule, load_labels, show, write_csv)
from log_parser import parse_log
from rules import rule_r1

THRESHOLDS = [2, 3, 4, 5, 6, 8, 10, 12, 13]       # window stays 300 seconds
WINDOWS = [30, 60, 120, 300, 600, 900, 1800]      # threshold stays 5 failures

HEADER = ["setting", "alerts", "tp", "fp", "fn", "tn", "precision", "recall", "f1", "false_positive_rate"]


def try_setting(events, labels, base_config, **changes):
    """Run rule R1 with changed settings and return one result row."""
    config = dict(base_config, **changes)
    alerts = rule_r1(events, config)
    tp, fp, tn, fn = count_for_rule(labels, alerts, "R1")
    m = calculate_metrics(tp, fp, tn, fn)
    return [len(alerts), tp, fp, fn, tn, show(m["precision"]), show(m["recall"]),
            show(m["f1"]), show(m["fpr"])]


def print_table(title, first_column, rows):
    print(title)
    print("%-12s %6s %3s %3s %3s %3s %10s %8s %8s %8s" % (first_column, "alerts", "TP", "FP", "FN", "TN",
                                                         "Precision", "Recall", "F1", "FPR"))
    for row in rows:
        print("%-12s %6d %3d %3d %3d %3d %10s %8s %8s %8s" % tuple(row))
    print()


def main():
    with open(CONFIG_FILE, encoding="utf-8") as f:
        base = json.load(f)["R1"]
    labels = load_labels(LABEL_FILE)
    events, rejected = parse_log(LOG_FILE)

    threshold_rows = [[str(n)] + try_setting(events, labels, base, threshold=n) for n in THRESHOLDS]
    window_rows = [[str(t)] + try_setting(events, labels, base, window_seconds=t) for t in WINDOWS]

    print_table("R1 threshold N (window = %d seconds)" % base["window_seconds"], "N", threshold_rows)
    print_table("R1 window T in seconds (threshold = %d failures)" % base["threshold"], "T", window_rows)

    write_csv(RESULT_FOLDER + "/sensitivity_threshold.csv", ["threshold"] + HEADER[1:], threshold_rows)
    write_csv(RESULT_FOLDER + "/sensitivity_window.csv", ["window_seconds"] + HEADER[1:], window_rows)
    print("Result files written to", RESULT_FOLDER)


if __name__ == "__main__":
    main()