# generate_dataset.py  (Week 2)
# Purpose: create a synthetic, labelled log dataset for the project.
# Run from the project root folder:  python data/generate_dataset.py
# Output files (inside the data/ folder):
#   sample_logs.csv       - the log events (the analyzer will read this file)
#   labels.csv            - the expected result for every test case
#   malformed_sample.csv  - a few bad rows, used later for malformed-input tests

import csv
import random
from datetime import datetime, timedelta

random.seed(42)  # fixed seed = the same dataset every time (reproducible)

BASE_DAY = datetime(2026, 3, 2)      # all events happen on this day
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

events = []   # every log line
labels = []   # one label for every test case


def at(hour, minute=0, second=0):
    """Return a time on BASE_DAY."""
    return BASE_DAY + timedelta(hours=hour, minutes=minute, seconds=second)


def add_case(description, is_suspicious, expected_rules, user, ip, items):
    """Save one test case.
    items is a list of (time, source, event_type, message) tuples."""
    case_id = "C%03d" % (len(labels) + 1)
    for when, source, event_type, message in items:
        events.append({
            "timestamp": when.strftime(TIME_FORMAT),
            "source": source,
            "event_type": event_type,
            "username": user,
            "source_ip": ip,
            "message": message,
        })
    times = [item[0] for item in items]
    labels.append({
        "case_id": case_id,
        "description": description,
        "is_suspicious": is_suspicious,      # 1 = suspicious, 0 = benign
        "expected_rules": expected_rules,    # for example "R1;R2" (empty if benign)
        "username": user,
        "source_ip": ip,
        "start_time": min(times).strftime(TIME_FORMAT),
        "end_time": max(times).strftime(TIME_FORMAT),
    })


# ---------- small helper functions that build lists of events ----------

def failed_logins(start, count, gap_seconds):
    return [(start + timedelta(seconds=gap_seconds * i),
             "auth_server", "LOGIN_FAILED", "Wrong password")
            for i in range(count)]


def success_login(when):
    return [(when, "auth_server", "LOGIN_SUCCESS", "User logged in")]


def denied_access(start, count, gap_seconds):
    return [(start + timedelta(seconds=gap_seconds * i),
             "file_server", "ACCESS_DENIED", "Denied: /finance/salaries.xlsx")
            for i in range(count)]


def many_requests(start, count, per_second):
    return [(start + timedelta(seconds=i // per_second),
             "web_server", "FILE_ACCESS", "GET /index.html")
            for i in range(count)]


# ---------- 1) NORMAL activity (25 benign cases) ----------

normal_users = ["sara", "bilal", "zainab", "hamza", "maryam", "usman", "hira",
                "fahad", "noor", "daniyal", "iqra", "taha", "laiba", "salman",
                "anum", "rizwan", "kinza", "adeel", "mahnoor", "shayan",
                "areeba", "faizan", "sana", "owais", "rabia"]
shared_files = ["/shared/report.docx", "/shared/budget.xlsx",
                "/shared/notes.txt", "/shared/slides.pptx"]

for i, name in enumerate(normal_users):
    ip = "192.168.1." + str(100 + i)
    t = at(8 + random.randint(0, 2), random.randint(0, 59))
    items = []
    description = "Normal workday activity"
    if i % 5 == 0:                       # every 5th user mistypes a password once
        items += failed_logins(t - timedelta(seconds=30), 1, 0)
        description = "Normal workday activity with one mistyped password"
    items += success_login(t)
    for _ in range(random.randint(3, 7)):
        t = t + timedelta(minutes=random.randint(2, 25), seconds=random.randint(0, 59))
        items.append((t, "file_server", "FILE_ACCESS",
                      "Opened " + random.choice(shared_files)))
    t = t + timedelta(minutes=random.randint(5, 30))
    items.append((t, "auth_server", "LOGOUT", "User logged out"))
    add_case(description, 0, "", name, ip, items)

# ---------- 2) SUSPICIOUS cases (should trigger rules) ----------

# R1: repeated failed logins (threshold = 5 failures in 300 seconds)
add_case("Brute force: 12 failed logins, 5 seconds apart", 1, "R1",
         "admin", "203.0.113.10", failed_logins(at(10, 0), 12, 5))
add_case("Exactly at threshold: 5 failed logins, 10 seconds apart", 1, "R1",
         "guest", "203.0.113.11", failed_logins(at(11, 0), 5, 10))
add_case("Above threshold: 6 failed logins, 20 seconds apart", 1, "R1",
         "root", "203.0.113.12", failed_logins(at(11, 30), 6, 20))

# R2: successful login after repeated failures (R1 also fires, because 5 failures)
add_case("6 failed logins then a successful login", 1, "R1;R2",
         "ali", "203.0.113.13",
         failed_logins(at(12, 0), 6, 8) + success_login(at(12, 1, 10)))
add_case("Exactly 5 failed logins then a successful login", 1, "R1;R2",
         "farhan", "203.0.113.14",
         failed_logins(at(12, 30), 5, 10) + success_login(at(12, 31, 5)))

# R3: privileged account change
add_case("New user account created from an unknown address", 1, "R3",
         "svc_web", "203.0.113.20",
         [(at(13, 0), "admin_console", "USER_CREATED",
           "New account backdoor01 created")])
add_case("Account added to the Administrators group", 1, "R3",
         "temp_user", "203.0.113.21",
         [(at(13, 10), "admin_console", "ADDED_TO_ADMIN_GROUP",
           "temp_user added to Administrators")])
add_case("Privilege level of an account changed", 1, "R3",
         "contractor", "203.0.113.22",
         [(at(13, 20), "admin_console", "PRIVILEGE_CHANGE",
           "contractor privilege raised to admin")])

# R4: unusual activity volume (threshold = 50 events in 60 seconds)
add_case("Burst: 60 requests from one address in 30 seconds", 1, "R4",
         "scanner", "203.0.113.30", many_requests(at(14, 0), 60, 2))
add_case("Exactly at threshold: 50 requests in 49 seconds", 1, "R4",
         "crawler", "203.0.113.31", many_requests(at(14, 10), 50, 1))

# R5: repeated access denied (threshold = 5 denials in 120 seconds)
add_case("6 access-denied events, 10 seconds apart", 1, "R5",
         "intern", "203.0.113.40", denied_access(at(15, 0), 6, 10))
add_case("Exactly at threshold: 5 access-denied events", 1, "R5",
         "vendor", "203.0.113.41", denied_access(at(15, 10), 5, 15))
add_case("10 access-denied events, 5 seconds apart", 1, "R5",
         "tempstaff", "203.0.113.42", denied_access(at(15, 20), 10, 5))

# R6: off-hours login (00:00 to 04:59)
add_case("Successful login at 02:30", 1, "R6", "nightowl", "203.0.113.50",
         success_login(at(2, 30)))
add_case("Successful login at 03:45", 1, "R6", "ghost", "203.0.113.51",
         success_login(at(3, 45)))

# A suspicious case that the rules are NOT designed to catch (low and slow attack)
add_case("Low and slow attack: 12 failed logins, 150 seconds apart", 1, "R1",
         "patient", "203.0.113.60", failed_logins(at(9, 0), 12, 150))

# ---------- 3) BENIGN boundary and tricky cases ----------

add_case("Two mistyped passwords then a successful login", 0, "",
         "waleed", "192.168.1.60",
         failed_logins(at(9, 30), 2, 15) + success_login(at(9, 31)))
add_case("4 failed logins (below threshold) then a successful login", 0, "",
         "ayesha", "192.168.1.61",
         failed_logins(at(10, 30), 4, 10) + success_login(at(10, 31)))
add_case("4 access-denied events (below threshold)", 0, "",
         "bushra", "192.168.1.62", denied_access(at(11, 0), 4, 20))
add_case("Backup job: 49 requests in 48 seconds (below threshold)", 0, "",
         "backup_job", "192.168.1.63", many_requests(at(13, 30), 49, 1))

# Legitimate activity that a simple rule may still flag (expected false positives)
add_case("Legitimate: IT admin creates an account (approved ticket)", 0, "",
         "it_admin", "192.168.1.5",
         [(at(9, 0), "admin_console", "USER_CREATED",
           "New account intern02 created (ticket 1042)")])
add_case("Legitimate: night-shift guard logs in at 01:15", 0, "",
         "nightguard", "192.168.1.70", success_login(at(1, 15)))

# ---------- 4) write the files ----------

events.sort(key=lambda e: e["timestamp"])   # real logs are in time order

with open("data/sample_logs.csv", "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=["timestamp", "source", "event_type",
                                           "username", "source_ip", "message"])
    writer.writeheader()
    writer.writerows(events)

with open("data/labels.csv", "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=["case_id", "description", "is_suspicious",
                                           "expected_rules", "username", "source_ip",
                                           "start_time", "end_time"])
    writer.writeheader()
    writer.writerows(labels)

malformed_lines = [
    "timestamp,source,event_type,username,source_ip,message",
    "2026-03-02 09:00:00,auth_server,LOGIN_SUCCESS,sara,192.168.1.10,User logged in",
    "2026-13-45 09:01:00,auth_server,LOGIN_FAILED,bilal,192.168.1.11,Invalid date",
    "2026-03-02 09:02:00,auth_server,,zainab,192.168.1.12,Missing event type",
    ",,,,,",
    "2026-03-02 09:03:00,auth_server,LOGIN_FAILED",
    "2026-03-02 09:04:00,auth_server,LOGIN_SUCCESS,hamza,192.168.1.13,User logged in",
    "garbage line with no commas",
    "2026-03-02 09:05:00,auth_server,LOGOUT,sara,192.168.1.10,User logged out",
]
with open("data/malformed_sample.csv", "w", encoding="utf-8") as f:
    f.write("\n".join(malformed_lines) + "\n")

# ---------- 5) print a short summary ----------

suspicious = sum(1 for lab in labels if lab["is_suspicious"] == 1)
print("Dataset created successfully.")
print("Total events :", len(events))
print("Total cases  :", len(labels))
print("  suspicious :", suspicious)
print("  benign     :", len(labels) - suspicious)
print("Files written: data/sample_logs.csv, data/labels.csv, data/malformed_sample.csv")