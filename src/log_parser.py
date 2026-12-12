# log_parser.py  (Week 3)
# Purpose: read a CSV log file, check every row, and return
#   1) events   - the valid rows, as dictionaries
#   2) rejected - the bad rows, with line number and reason
# A bad row never crashes the program; it is counted and reported.

import csv
import os
from datetime import datetime

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def clean(value):
    """Remove extra spaces. Return None if the value is missing or empty."""
    value = (value or "").strip()
    if value == "":
        return None
    return value


def check_path(path):
    """Basic input safety: the file must be an existing .csv file."""
    if not str(path).lower().endswith(".csv"):
        raise ValueError("Only .csv log files are supported: " + str(path))
    if not os.path.isfile(path):
        raise FileNotFoundError("Log file not found: " + str(path))


def parse_log(path):
    """Read the CSV file. Return (events, rejected)."""
    check_path(path)
    events = []
    rejected = []

    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for line_no, row in enumerate(reader, start=2):   # line 1 is the header
            timestamp_text = clean(row.get("timestamp"))
            event_type = clean(row.get("event_type"))

            # 1) required fields
            if timestamp_text is None or event_type is None:
                rejected.append({"line_no": line_no,
                                 "reason": "missing timestamp or event_type"})
                continue

            # 2) timestamp format
            try:
                timestamp = datetime.strptime(timestamp_text, TIME_FORMAT)
            except ValueError:
                rejected.append({"line_no": line_no,
                                 "reason": "invalid timestamp '" + timestamp_text + "'"})
                continue

            # 3) the row is good: normalize it into one common structure
            events.append({
                "event_id": len(events) + 1,
                "timestamp": timestamp,
                "source": clean(row.get("source")),
                "event_type": event_type.upper(),
                "username": clean(row.get("username")),
                "source_ip": clean(row.get("source_ip")),
                "message": clean(row.get("message")),
                "line_no": line_no,
            })

    return events, rejected