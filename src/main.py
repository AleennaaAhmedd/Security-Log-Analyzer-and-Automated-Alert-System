# main.py  (Week 4)
# Command-line entry point of the Security Log Analyzer.
# Example (from the project root folder):
#   python src/main.py --input data/sample_logs.csv

import argparse
import json
import sys
import time

from alerts import add_alert_ids
from log_parser import parse_log
from rules import run_all_rules
from storage import export_alerts_json, read_summary, save_to_database


def main():
    parser = argparse.ArgumentParser(
        description="Security Log Analyzer and Automated Alert System")
    parser.add_argument("--input", required=True, help="CSV log file to analyze")
    parser.add_argument("--config", default="config/rules_config.json",
                        help="rule settings file (default: config/rules_config.json)")
    parser.add_argument("--db", default="output/results.db",
                        help="SQLite database to create (default: output/results.db)")
    parser.add_argument("--json", default="output/alerts.json",
                        help="JSON file for the alerts (default: output/alerts.json)")
    args = parser.parse_args()

    # 1) load settings and parse the log file
    started = time.perf_counter()
    try:
        with open(args.config, encoding="utf-8") as f:
            config = json.load(f)
        events, rejected = parse_log(args.input)
    except (OSError, ValueError) as error:      # missing file, bad path, bad JSON
        print("Error:", error)
        sys.exit(1)

    # 2) apply the rules
    try:
        alerts = run_all_rules(events, config)
    except KeyError as error:
        print("Error: missing setting in the configuration file:", error)
        sys.exit(1)
    add_alert_ids(alerts)
    seconds = time.perf_counter() - started

    # 3) save the results
    save_to_database(args.db, events, rejected, alerts)
    export_alerts_json(args.json, alerts)

    # 4) show the results
    print("Input file :", args.input)
    if rejected:
        print("Rejected rows:")
        for row in rejected[:10]:
            print("  line", row["line_no"], "-", row["reason"])
        if len(rejected) > 10:
            print("  ... and", len(rejected) - 10, "more")
    print()
    for alert in alerts:
        print("%s | %-6s | %s | %-12s | %s" % (alert["alert_id"], alert["severity"],
              alert["rule_id"], alert["affected_entity"], alert["reason"]))

    summary = read_summary(args.db)               # numbers come from the saved database
    print()
    print("===== SUMMARY =====")
    print("Events processed :", summary["events"])
    print("Rows rejected    :", summary["rejected"])
    print("Alerts generated :", summary["alerts"])
    print("Alerts by rule   :", ", ".join("%s=%d" % (k, v) for k, v in summary["by_rule"].items()))
    print("Alerts by severity:", ", ".join(
        "%s=%d" % (level, summary["by_severity"].get(level, 0)) for level in ["High", "Medium", "Low"]))
    print("Processing time  : %.3f seconds" % seconds)
    print("Saved to         :", args.db, "and", args.json)


if __name__ == "__main__":
    main()