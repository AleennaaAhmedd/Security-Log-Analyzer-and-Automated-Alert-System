# main.py  (Week 4, extended in Week 7: --format, --year, --allowlist, --notify)
# Command-line entry point of the Security Log Analyzer.
# Example (from the project root folder):
#   python src/main.py --input data/sample_logs.csv

import argparse
import json
import sys
import time

from allowlist import load_allowlist
from notifier import notify
from pipeline import analyze, load_events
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
    parser.add_argument("--format", default="csv", choices=["csv", "auth"],
                        help="log format: csv (default) or auth (Linux auth.log)")
    parser.add_argument("--year", type=int, default=None,
                        help="year of the log (auth.log lines have no year; default: this year)")
    parser.add_argument("--allowlist", default=None,
                        help="optional allowlist JSON file, for example config/allowlist.json")
    parser.add_argument("--notify", action="store_true",
                        help="write High alerts to output/notifications.log (and e-mail if configured)")
    args = parser.parse_args()

    # 1) load settings and parse the log file
    started = time.perf_counter()
    try:
        with open(args.config, encoding="utf-8") as f:
            config = json.load(f)
        allowlist = load_allowlist(args.allowlist) if args.allowlist else None
        events, rejected = load_events(args.input, args.format, args.year)
    except (OSError, ValueError) as error:      # missing file, bad path, bad JSON
        print("Error:", error)
        sys.exit(1)

    # 2) apply the rules
    try:
        alerts, suppressed = analyze(events, config, allowlist)
    except KeyError as error:
        print("Error: missing setting in the configuration file:", error)
        sys.exit(1)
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
    for alert in suppressed:
        print("Suppressed by allowlist: %s | %s | %s" % (
            alert["rule_id"], alert["affected_entity"], alert["allowlist_reason"]))
    if args.notify:
        print("Notifications written:", notify(alerts))
    print()
    print("===== SUMMARY =====")
    print("Events processed :", summary["events"])
    print("Rows rejected    :", summary["rejected"])
    print("Alerts generated :", summary["alerts"])
    print("Alerts by rule   :", ", ".join("%s=%d" % (k, v) for k, v in summary["by_rule"].items()))
    print("Alerts by severity:", ", ".join(
        "%s=%d" % (level, summary["by_severity"].get(level, 0)) for level in ["High", "Medium", "Low"]))
    if suppressed:
        print("Suppressed alerts:", len(suppressed))
    print("Processing time  : %.3f seconds" % seconds)
    print("Saved to         :", args.db, "and", args.json)


if __name__ == "__main__":
    main()
