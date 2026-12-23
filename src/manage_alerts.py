# manage_alerts.py  (Week 7)
# Purpose: alert life cycle for the analyst. Every alert starts as "New".
#   python src/manage_alerts.py --list
#   python src/manage_alerts.py --list --status New
#   python src/manage_alerts.py --id ALERT-0003 --status Investigating --note "checking with owner"
# The status is saved in the database table alert_status and survives new runs.

import argparse
import sqlite3
import sys

from storage import STATUSES, get_statuses, set_status


def main():
    parser = argparse.ArgumentParser(description="Change or list the status of alerts")
    parser.add_argument("--db", default="output/results.db")
    parser.add_argument("--list", action="store_true", help="list alerts with their status")
    parser.add_argument("--id", help="alert id, for example ALERT-0003")
    parser.add_argument("--status", choices=STATUSES)
    parser.add_argument("--note", default="")
    args = parser.parse_args()

    conn = sqlite3.connect(args.db)
    try:
        rows = conn.execute("SELECT alert_id, severity, rule_id, affected_entity, alert_key "
                            "FROM alerts ORDER BY alert_id").fetchall()
    except sqlite3.OperationalError:
        print("Error: no alerts table. Run main.py first.")
        sys.exit(1)
    conn.close()
    statuses = get_statuses(args.db)

    if args.id:
        if not args.status:
            print("Error: give --status together with --id")
            sys.exit(1)
        match = [row for row in rows if row[0] == args.id]
        if not match:
            print("Error: no alert with the id", args.id)
            sys.exit(1)
        set_status(args.db, match[0][4], args.status, args.note)
        print(args.id, "->", args.status)
        return

    for alert_id, severity, rule_id, entity, key in rows:
        status = statuses.get(key, ("New", "", ""))[0]
        if args.status is None or status == args.status:
            print("%s | %-6s | %s | %-14s | %s" % (alert_id, severity, rule_id, entity, status))


if __name__ == "__main__":
    main()
