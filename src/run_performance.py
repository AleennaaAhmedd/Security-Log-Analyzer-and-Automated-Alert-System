# run_performance.py  (Week 5)
# Purpose: measure the processing time for different numbers of log records.
# It creates temporary random log files, runs the whole pipeline on each, and removes them.
# Run from the project root folder:  python src/run_performance.py

import datetime
import json
import os
import platform
import random
import time

from alerts import add_alert_ids
from evaluate import CONFIG_FILE, RESULT_FOLDER, write_csv
from log_parser import parse_log
from rules import run_all_rules
from storage import save_to_database

SIZES = [1000, 5000, 10000, 50000, 100000]
REPEATS = 3
TEMP_LOG = "output/performance_temp.csv"
TEMP_DB = "output/performance_temp.db"

EVENT_TYPES = ["LOGIN_SUCCESS", "LOGIN_FAILED", "LOGOUT", "FILE_ACCESS", "ACCESS_DENIED", "USER_CREATED"]
WEIGHTS = [25, 10, 20, 40, 4, 0.1]


def make_big_log(path, count, seed=42):
    """Write a random log with 'count' records (500 users, one working day)."""
    generator = random.Random(seed)
    day = datetime.datetime(2026, 3, 2, 8, 0, 0)
    seconds = sorted(generator.randint(0, 36000) for _ in range(count))   # 08:00 to 18:00
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write("timestamp,source,event_type,username,source_ip,message\n")
        for second in seconds:
            number = generator.randint(0, 499)
            event_type = generator.choices(EVENT_TYPES, WEIGHTS)[0]
            when = day + datetime.timedelta(seconds=second)
            f.write("%s,test_server,%s,user%03d,10.0.%d.%d,generated event\n"
                    % (when.strftime("%Y-%m-%d %H:%M:%S"), event_type, number,
                       number // 250, number % 250 + 1))


def one_run(config):
    """Run the pipeline once. Return times in seconds and the number of alerts."""
    t0 = time.perf_counter()
    events, rejected = parse_log(TEMP_LOG)
    t1 = time.perf_counter()
    alerts = add_alert_ids(run_all_rules(events, config))
    t2 = time.perf_counter()
    save_to_database(TEMP_DB, events, rejected, alerts)
    t3 = time.perf_counter()
    return t1 - t0, t2 - t1, t3 - t2, len(alerts)


def main():
    with open(CONFIG_FILE, encoding="utf-8") as f:
        config = json.load(f)

    environment = [
        "Date: " + datetime.date.today().isoformat(),
        "Python: " + platform.python_version(),
        "System: " + platform.platform(),
        "Processor: " + (platform.processor() or "unknown"),
        "CPU cores: " + str(os.cpu_count()),
        "Runs per size: " + str(REPEATS) + " (the table shows the average)",
    ]
    print("\n".join(environment))
    print()
    print("%-8s %9s %9s %9s %9s %12s %7s" % ("Records", "Parse(s)", "Rules(s)", "Save(s)", "Total(s)",
                                              "Records/s", "Alerts"))
    rows = []
    for size in SIZES:
        make_big_log(TEMP_LOG, size)
        runs = [one_run(config) for _ in range(REPEATS)]
        parse_time = sum(r[0] for r in runs) / REPEATS
        rules_time = sum(r[1] for r in runs) / REPEATS
        save_time = sum(r[2] for r in runs) / REPEATS
        total = parse_time + rules_time + save_time
        speed = size / total
        alerts = runs[0][3]
        print("%-8d %9.3f %9.3f %9.3f %9.3f %12.0f %7d" % (size, parse_time, rules_time, save_time,
                                                          total, speed, alerts))
        rows.append([size, "%.3f" % parse_time, "%.3f" % rules_time, "%.3f" % save_time,
                     "%.3f" % total, "%.0f" % speed, alerts])

    os.remove(TEMP_LOG)
    os.remove(TEMP_DB)
    write_csv(RESULT_FOLDER + "/performance.csv",
              ["records", "parse_seconds", "rules_seconds", "save_seconds", "total_seconds",
               "records_per_second", "alerts"], rows)
    with open(RESULT_FOLDER + "/performance_environment.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(environment) + "\n")
    print()
    print("Result files written to", RESULT_FOLDER)


if __name__ == "__main__":
    main()