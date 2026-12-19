# show_alerts.py  (Week 4)
# Purpose: look at the saved results and trace an alert back to its evidence.
#   python src/show_alerts.py                  -> list all saved alerts
#   python src/show_alerts.py ALERT-0001       -> show one alert and its evidence events
# Optional second argument: path of the database (default output/results.db)

import sqlite3
import sys

alert_id = sys.argv[1] if len(sys.argv) > 1 else None
db_path = sys.argv[2] if len(sys.argv) > 2 else "output/results.db"

conn = sqlite3.connect(db_path)

if alert_id is None:
    for row in conn.execute("SELECT alert_id, severity, rule_id, affected_entity, timestamp "
                            "FROM alerts ORDER BY alert_id"):
        print(" | ".join(str(value) for value in row))
else:
    alert = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
    if alert is None:
        print("No alert with the id", alert_id)
        sys.exit(1)
    print("Alert    :", alert[0])
    print("Rule     :", alert[1], "-", alert[2])
    print("Severity :", alert[3])
    print("Time     :", alert[4])
    print("Entity   :", alert[5])
    print("Reason   :", alert[6])
    ids = [int(i) for i in alert[7].split(",")]
    placeholders = ",".join("?" * len(ids))            # one ? for each id
    print()
    print("Evidence events:")
    for row in conn.execute("SELECT event_id, line_no, timestamp, event_type, username, source_ip "
                            "FROM events WHERE event_id IN (" + placeholders + ") ORDER BY event_id", ids):
        print("  event", row[0], "| file line", row[1], "|", row[2], "|", row[3], "|", row[4], "|", row[5])

conn.close()