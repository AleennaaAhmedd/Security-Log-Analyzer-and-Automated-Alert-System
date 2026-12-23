# watch.py  (Week 7)
# Purpose: near real-time monitoring. Every N seconds the log file is read again,
# the rules run, and ONLY NEW alerts are shown (and notified). It is polling,
# not true streaming, but it is simple and it works for a growing log file.
#   python src/watch.py --input data/live_auth.log --format auth --interval 5
#   python src/watch.py --input data/live_auth.log --format auth --cycles 3     (stops after 3 checks)

import argparse
import json
import sys
import time

from alerts import alert_key
from allowlist import load_allowlist
from notifier import notify
from pipeline import analyze, load_events
from storage import export_alerts_json, save_to_database


def check_once(args, config, allowlist, seen):
    """One check. Return the list of NEW alerts (not seen in earlier checks)."""
    events, rejected = load_events(args.input, args.format, args.year)
    alerts, _suppressed = analyze(events, config, allowlist)
    new_alerts = [a for a in alerts if alert_key(a) not in seen]
    seen.update(alert_key(a) for a in alerts)
    save_to_database(args.db, events, rejected, alerts)
    export_alerts_json(args.json, alerts)
    return new_alerts


def main():
    parser = argparse.ArgumentParser(description="Watch a log file and report new alerts")
    parser.add_argument("--input", required=True)
    parser.add_argument("--format", default="csv", choices=["csv", "auth"])
    parser.add_argument("--year", type=int, default=None)
    parser.add_argument("--config", default="config/rules_config.json")
    parser.add_argument("--allowlist", default=None)
    parser.add_argument("--db", default="output/results.db")
    parser.add_argument("--json", default="output/alerts.json")
    parser.add_argument("--interval", type=float, default=5, help="seconds between checks")
    parser.add_argument("--cycles", type=int, default=0, help="number of checks (0 = until Ctrl+C)")
    args = parser.parse_args()

    try:
        with open(args.config, encoding="utf-8") as f:
            config = json.load(f)
        allowlist = load_allowlist(args.allowlist) if args.allowlist else None
    except (OSError, ValueError) as error:
        print("Error:", error)
        sys.exit(1)

    seen = set()
    cycle = 0
    print("Watching %s every %s seconds (Ctrl+C to stop)" % (args.input, args.interval))
    try:
        while args.cycles == 0 or cycle < args.cycles:
            cycle += 1
            try:
                new_alerts = check_once(args, config, allowlist, seen)
            except (OSError, ValueError) as error:
                print("Error:", error)
                sys.exit(1)
            stamp = time.strftime("%H:%M:%S")
            print("[%s] check %d: %d new alert(s)" % (stamp, cycle, len(new_alerts)))
            for a in new_alerts:
                print("  NEW %s | %-6s | %s | %-14s | %s" % (
                    a["alert_id"], a["severity"], a["rule_id"], a["affected_entity"], a["reason"]))
            notify(new_alerts)
            if args.cycles == 0 or cycle < args.cycles:
                time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
