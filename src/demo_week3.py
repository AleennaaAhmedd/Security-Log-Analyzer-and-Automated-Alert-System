# demo_week3.py  (Week 3)
# Purpose: run the parser and rules R1 and R2 on the dataset and print the alerts.
# Run from the project root folder:  python src/demo_week3.py

import json

from log_parser import parse_log
from rules import rule_r1, rule_r2

LOG_FILE = "data/sample_logs.csv"
CONFIG_FILE = "config/rules_config.json"

with open(CONFIG_FILE, encoding="utf-8") as f:
    config = json.load(f)

events, rejected = parse_log(LOG_FILE)
print("File           :", LOG_FILE)
print("Accepted events:", len(events))
print("Rejected rows  :", len(rejected))
for row in rejected:
    print("  line", row["line_no"], "-", row["reason"])

alerts = rule_r1(events, config["R1"]) + rule_r2(events, config["R2"])
alerts.sort(key=lambda alert: alert["timestamp"])

# to show evidence we need to find an event from its id
events_by_id = {event["event_id"]: event for event in events}

print()
print("Alerts generated:", len(alerts))
for alert in alerts:
    lines = [events_by_id[i]["line_no"] for i in alert["evidence_event_ids"]]
    print()
    print("ALERT:", alert["rule_id"], "-", alert["rule_name"], "| Severity:", alert["severity"])
    print("  Entity   :", alert["affected_entity"])
    print("  Time     :", alert["timestamp"])
    print("  Reason   :", alert["reason"])
    print("  Evidence : event ids", alert["evidence_event_ids"])
    print("             file lines", lines)

print()
print("Alerts per rule:")
for rule_id in ["R1", "R2"]:
    count = sum(1 for alert in alerts if alert["rule_id"] == rule_id)
    print(" ", rule_id, ":", count)