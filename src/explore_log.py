# explore_log.py  (Week 1)
# Purpose: read a CSV log file and print a simple summary.
# Run from the project root folder:  python src/explore_log.py

import csv
from collections import Counter
from datetime import datetime

LOG_FILE = "data/sample_logs_mini.csv"
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

good_rows = 0
bad_rows = 0
event_counts = Counter()   # how many times each event type appears
user_counts = Counter()    # how many events per username
ip_counts = Counter()      # how many events per IP address

with open(LOG_FILE, newline="", encoding="utf-8") as f:
    reader = csv.DictReader(f)
    for line_no, row in enumerate(reader, start=2):  # line 1 is the header
        # 1) required fields must not be empty
        if not row["timestamp"] or not row["event_type"]:
            print(f"Line {line_no}: REJECTED - missing timestamp or event_type")
            bad_rows += 1
            continue

        # 2) timestamp must be in the correct format
        try:
            datetime.strptime(row["timestamp"], TIME_FORMAT)
        except ValueError:
            print(f"Line {line_no}: REJECTED - invalid timestamp '{row['timestamp']}'")
            bad_rows += 1
            continue

        # 3) row is good, so count it
        good_rows += 1
        event_counts[row["event_type"]] += 1
        user_counts[row["username"]] += 1
        ip_counts[row["source_ip"]] += 1

print()
print("===== LOG SUMMARY =====")
print("Accepted records:", good_rows)
print("Rejected records:", bad_rows)
print()
print("Events by type:")
for name, count in event_counts.most_common():
    print(f"  {name}: {count}")
print()
print("Events by user:", dict(user_counts))
print("Events by IP:  ", dict(ip_counts))