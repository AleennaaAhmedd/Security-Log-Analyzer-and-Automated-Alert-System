# auth_parser.py  (Week 7)
# Purpose: read a real Linux log (/var/log/auth.log style, sshd, sudo, useradd)
# and turn each useful line into the SAME event dictionary that log_parser.py makes.
# Because the format is the same, all rules R1-R7 work without any change.
#
# Supported line starts:
#   Mar  2 01:15:00 host sshd[123]: ...              (classic syslog, no year)
#   2026-03-02T01:15:00.123456+05:00 host sshd[1]: ... (ISO format)
# Lines that are valid syslog but not useful (CRON, etc.) are skipped.
# Lines that are not syslog at all are rejected with a reason.

import os
import re
from datetime import datetime

MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
          "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}

CLASSIC = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)\s+(\S+)\s+([\w\-./]+)(?:\[\d+\])?:\s*(.*)$")
ISO = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\S*\s+(\S+)\s+([\w\-./]+)(?:\[\d+\])?:\s*(.*)$")

# (pattern, event_type, which group is the user, which group is the IP)
PATTERNS = [
    (re.compile(r"^Failed password for (?:invalid user )?(\S+) from (\S+) port"), "LOGIN_FAILED", 1, 2),
    (re.compile(r"^Accepted \w+ for (\S+) from (\S+) port"), "LOGIN_SUCCESS", 1, 2),
    (re.compile(r"^new user: name=([^,\s]+)"), "USER_CREATED", 1, None),
    (re.compile(r"^add '(\S+)' to group '(?:sudo|wheel|admin)'"), "ADDED_TO_ADMIN_GROUP", 1, None),
    (re.compile(r"^user (\S+) added by \S+ to group (?:sudo|wheel|admin)"), "ADDED_TO_ADMIN_GROUP", 1, None),
    (re.compile(r"^(\S+) : command not allowed"), "ACCESS_DENIED", 1, None),
    (re.compile(r"^pam_unix\(\S+:session\): session closed for user (\S+)"), "LOGOUT", 1, None),
]


def check_path(path):
    if not str(path).lower().endswith((".log", ".txt")):
        raise ValueError("Only .log or .txt files are supported for the auth format: " + str(path))
    if not os.path.isfile(path):
        raise FileNotFoundError("Log file not found: " + str(path))


def read_time(line, year):
    """Return (timestamp, program, text) or None if the line is not syslog."""
    match = CLASSIC.match(line)
    if match:
        month, day, clock, _host, program, text = match.groups()
        if month not in MONTHS:
            return None
        stamp = "%d-%02d-%02d %s" % (year, MONTHS[month], int(day), clock)
        return datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S"), program, text
    match = ISO.match(line)
    if match:
        stamp, _host, program, text = match.groups()
        return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S"), program, text
    return None


def parse_auth_log(path, year=None):
    """Return (events, rejected), the same as parse_log()."""
    check_path(path)
    year = year or datetime.now().year
    events = []
    rejected = []

    with open(path, encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, start=1):
            line = line.rstrip("\n")
            if line.strip() == "":
                continue
            try:
                found = read_time(line, year)
            except ValueError:                          # for example 30 February
                rejected.append({"line_no": line_no, "reason": "invalid date in line"})
                continue
            if found is None:
                rejected.append({"line_no": line_no, "reason": "not a syslog line"})
                continue

            timestamp, program, text = found
            for pattern, event_type, user_group, ip_group in PATTERNS:
                match = pattern.match(text)
                if match:
                    events.append({
                        "event_id": len(events) + 1,
                        "timestamp": timestamp,
                        "source": program,
                        "event_type": event_type,
                        "username": match.group(user_group),
                        "source_ip": match.group(ip_group) if ip_group else None,
                        "message": text[:120],
                        "line_no": line_no,
                    })
                    break                               # no pattern matched = skipped line
    return events, rejected
