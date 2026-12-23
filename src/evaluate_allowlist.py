# evaluate_allowlist.py  (Week 7)
# Purpose: show how the allowlist changes the evaluation numbers on the labelled dataset.
# Important: the allowlist entries were written AFTER we saw the two false positives
# (C046, C047), so this is an example of business context, not independent proof.
# Run from the project root folder:  python src/evaluate_allowlist.py

import json

from evaluate import (CONFIG_FILE, LABEL_FILE, LOG_FILE, calculate_metrics, count_overall,
                      load_labels, show)
from allowlist import load_allowlist
from pipeline import analyze, load_events

config = json.load(open(CONFIG_FILE, encoding="utf-8"))
labels = load_labels(LABEL_FILE)
events, _ = load_events(LOG_FILE)

for title, allowlist in [("WITHOUT allowlist", None),
                         ("WITH allowlist   ", load_allowlist("config/allowlist.json"))]:
    alerts, suppressed = analyze(events, config, allowlist)
    tp, fp, tn, fn = count_overall(labels, alerts)
    m = calculate_metrics(tp, fp, tn, fn)
    print("%s alerts=%d  TP=%d FP=%d TN=%d FN=%d  precision=%s recall=%s F1=%s FPR=%s" % (
        title, len(alerts), tp, fp, tn, fn, show(m["precision"]), show(m["recall"]),
        show(m["f1"]), show(m["fpr"])))
