# rules.py  (Week 3: helper functions + rules R1 and R2)
# Each rule gets the list of events and its settings (from rules_config.json)
# and returns a list of alerts.

from alerts import make_alert


def sort_by_time(events):
    return sorted(events, key=lambda event: event["timestamp"])


def best_window(events, window_seconds):
    """Return the group of events that fit inside one time window and
    has the MOST events.

    Idea: think of a ruler that is window_seconds long. We slide it along the
    time line and remember the position where it covers the most events.
    """
    events = sort_by_time(events)
    best = []
    start = 0                                    # left end of the window
    for end in range(len(events)):               # right end of the window
        # move the left end forward while the window is too long
        while (events[end]["timestamp"] - events[start]["timestamp"]).total_seconds() > window_seconds:
            start += 1
        window = events[start:end + 1]
        if len(window) > len(best):
            best = window
    return best


def failed_logins_by_user(events):
    """Group LOGIN_FAILED events by username, for example {"ali": [e1, e2, ...]}."""
    groups = {}
    for event in events:
        if event["event_type"] == "LOGIN_FAILED" and event["username"]:
            groups.setdefault(event["username"], []).append(event)
    return groups


def rule_r1(events, config):
    """R1: repeated failed logins for one user inside one time window."""
    threshold = config["threshold"]
    window_seconds = config["window_seconds"]
    high_count = threshold * config["high_multiplier"]

    alerts = []
    for user, failures in failed_logins_by_user(events).items():
        window = best_window(failures, window_seconds)
        count = len(window)
        if count >= threshold:                   # at the threshold counts as a match
            severity = "High" if count >= high_count else "Medium"
            reason = ("%d failed logins for user '%s' within %d seconds (threshold %d)"
                      % (count, user, window_seconds, threshold))
            alerts.append(make_alert("R1", "Repeated failed logins", severity,
                                     window[-1]["timestamp"], user, reason, window))
    return alerts


def rule_r2(events, config):
    """R2: a successful login after repeated failed logins of the same user."""
    needed = config["failures_needed"]
    window_seconds = config["window_seconds"]
    failures_by_user = failed_logins_by_user(events)

    alerts = []
    for event in sort_by_time(events):
        if event["event_type"] != "LOGIN_SUCCESS" or not event["username"]:
            continue
        user = event["username"]

        # failures of this user that happened BEFORE the success, inside the window
        recent = []
        for failure in failures_by_user.get(user, []):
            gap = (event["timestamp"] - failure["timestamp"]).total_seconds()
            if 0 < gap <= window_seconds:
                recent.append(failure)

        if len(recent) >= needed:
            reason = ("Successful login for '%s' after %d failed logins within %d seconds"
                      % (user, len(recent), window_seconds))
            alerts.append(make_alert("R2", "Successful login after failures", "High",
                                     event["timestamp"], user, reason, recent + [event]))
    return alerts


# ---------------- Week 4: rules R3, R4, R5, R6 ----------------

def group_by(events, field, event_type=None):
    """Group events by a field (for example "source_ip").
    If event_type is given, only events of that type are used."""
    groups = {}
    for event in events:
        if event_type is not None and event["event_type"] != event_type:
            continue
        key = event[field]
        if key:                                  # skip events where the field is empty
            groups.setdefault(key, []).append(event)
    return groups


def rule_r3(events, config):
    """R3: privileged account change (every matching event gives one alert)."""
    alerts = []
    for event in sort_by_time(events):
        if event["event_type"] in config["event_types"]:
            user = event["username"] or "unknown"
            reason = ("Privileged change %s performed by '%s' from %s"
                      % (event["event_type"], user, event["source_ip"] or "unknown address"))
            alerts.append(make_alert("R3", "Privileged account change", "High",
                                     event["timestamp"], user, reason, [event]))
    return alerts


def rule_r4(events, config):
    """R4: unusual activity volume from one IP address inside one time window."""
    threshold = config["threshold"]
    window_seconds = config["window_seconds"]

    alerts = []
    for ip, ip_events in group_by(events, "source_ip").items():
        window = best_window(ip_events, window_seconds)
        count = len(window)
        if count >= threshold:
            reason = ("%d events from %s within %d seconds (threshold %d)"
                      % (count, ip, window_seconds, threshold))
            alerts.append(make_alert("R4", "Unusual activity volume", "Medium",
                                     window[-1]["timestamp"], ip, reason, window))
    return alerts


def rule_r5(events, config):
    """R5: repeated access denied for one user inside one time window."""
    threshold = config["threshold"]
    window_seconds = config["window_seconds"]
    medium_count = threshold * config["medium_multiplier"]

    alerts = []
    for user, denied in group_by(events, "username", "ACCESS_DENIED").items():
        window = best_window(denied, window_seconds)
        count = len(window)
        if count >= threshold:
            severity = "Medium" if count >= medium_count else "Low"
            reason = ("%d access denied events for '%s' within %d seconds (threshold %d)"
                      % (count, user, window_seconds, threshold))
            alerts.append(make_alert("R5", "Repeated access denied", severity,
                                     window[-1]["timestamp"], user, reason, window))
    return alerts


def rule_r6(events, config):
    """R6: successful login outside normal hours (start_hour <= hour < end_hour)."""
    alerts = []
    for event in sort_by_time(events):
        if event["event_type"] != "LOGIN_SUCCESS":
            continue
        hour = event["timestamp"].hour
        if config["start_hour"] <= hour < config["end_hour"]:
            user = event["username"] or "unknown"
            reason = ("Successful login for '%s' at %s, outside normal hours"
                      % (user, event["timestamp"].strftime("%H:%M:%S")))
            alerts.append(make_alert("R6", "Off-hours login", "Low",
                                     event["timestamp"], user, reason, [event]))
    return alerts


def rule_r7(events, config):
    """R7 (Week 7): password spraying = ONE IP address fails to log in as many
    DIFFERENT users inside one time window."""
    needed = config["distinct_users"]
    window_seconds = config["window_seconds"]

    failures = [e for e in events if e["event_type"] == "LOGIN_FAILED"
                and e["source_ip"] and e["username"]]
    alerts = []
    for ip, ip_events in group_by(failures, "source_ip").items():
        ip_events = sort_by_time(ip_events)
        counts = {}                              # user -> failures inside the window
        start = 0
        best, best_users = [], 0
        for end in range(len(ip_events)):
            user = ip_events[end]["username"]
            counts[user] = counts.get(user, 0) + 1
            while (ip_events[end]["timestamp"] - ip_events[start]["timestamp"]).total_seconds() > window_seconds:
                old = ip_events[start]["username"]
                counts[old] -= 1
                if counts[old] == 0:
                    del counts[old]
                start += 1
            if len(counts) > best_users:
                best_users = len(counts)
                best = ip_events[start:end + 1]
        if best_users >= needed:
            severity = "High" if best_users >= needed * 2 else "Medium"
            reason = ("%d different users failed to log in from %s within %d seconds (threshold %d)"
                      % (best_users, ip, window_seconds, needed))
            alerts.append(make_alert("R7", "Password spraying", severity,
                                     best[-1]["timestamp"], ip, reason, best))
    return alerts


def run_all_rules(events, config):
    """Run all rules and return all alerts in one list. R7 runs only if it is in the config."""
    alerts = []
    alerts += rule_r1(events, config["R1"])
    alerts += rule_r2(events, config["R2"])
    alerts += rule_r3(events, config["R3"])
    alerts += rule_r4(events, config["R4"])
    alerts += rule_r5(events, config["R5"])
    alerts += rule_r6(events, config["R6"])
    if "R7" in config:
        alerts += rule_r7(events, config["R7"])
    return alerts
