# alerts.py  (Week 3: first version)
# Purpose: build one alert as a dictionary.
# In Week 4 we will add alert IDs (ALERT-0001) and storage.


def make_alert(rule_id, rule_name, severity, timestamp, entity, reason, evidence_events):
    """Create an alert. evidence_events is the list of events that caused it."""
    return {
        "rule_id": rule_id,
        "rule_name": rule_name,
        "severity": severity,
        "timestamp": timestamp,
        "affected_entity": entity,
        "reason": reason,
        "evidence_event_ids": [event["event_id"] for event in evidence_events],
    }


def add_alert_ids(alerts):
    """Sort the alerts by time and give each one an ID like ALERT-0001."""
    alerts.sort(key=lambda alert: (alert["timestamp"], alert["rule_id"], alert["affected_entity"]))
    for number, alert in enumerate(alerts, start=1):
        alert["alert_id"] = "ALERT-%04d" % number
    return alerts


# ---------------- Week 7 ----------------

def alert_key(alert):
    """A stable name for an alert: rule + entity + time.
    ALERT-0001 can change when new logs arrive, this key does not."""
    return "%s|%s|%s" % (alert["rule_id"], alert["affected_entity"],
                         alert["timestamp"].strftime("%Y-%m-%d %H:%M:%S"))
