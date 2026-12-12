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