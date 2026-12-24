"""Glue between the platform and the detection engine of Version 1/2 (src/).
The rules R1-R7 are NOT copied or changed: src/pipeline.py is called as it is."""
import json
from collections import Counter

from django.conf import settings
from django.utils import timezone

from alerts import alert_key  # noqa: F401  (src/alerts.py, kept for completeness)
from pipeline import analyze, load_events

from . import mitre_info


def load_config():
    with open(settings.RULES_CONFIG_PATH, encoding="utf-8") as f:
        return json.load(f)


def run_engine(path, log_format, year=None):
    """Parse a log file and run all rules. Return a dict with events, rejected and alert dicts."""
    events, rejected = load_events(path, log_format, year)
    alerts, suppressed = analyze(events, load_config())
    by_id = {event["event_id"]: event for event in events}
    return {"events": events, "rejected": rejected,
            "alerts": [alert_fields(alert, by_id) for alert in alerts]}


def aware(moment):
    return timezone.make_aware(moment) if timezone.is_naive(moment) else moment


def most_common(values):
    values = [v for v in values if v]
    return Counter(values).most_common(1)[0][0] if values else ""


def alert_fields(alert, events_by_id):
    """Turn an engine alert (dict) into the fields of the Alert model."""
    evidence_events = [events_by_id[i] for i in alert["evidence_event_ids"] if i in events_by_id]
    entity = alert["affected_entity"]
    looks_like_ip = entity.replace(".", "").isdigit() or ":" in entity
    source_ip = entity if looks_like_ip else most_common(e["source_ip"] for e in evidence_events)
    username = "" if looks_like_ip else entity
    if looks_like_ip:
        username = most_common(e["username"] for e in evidence_events)

    technique = alert.get("mitre_id", "")
    info = mitre_info.describe(technique) if technique else None
    return {
        "engine_id": alert["alert_id"],
        "rule_id": alert["rule_id"],
        "rule_name": alert["rule_name"],
        "title": alert["rule_name"],
        "description": alert["reason"],
        "severity": alert["severity"],
        "timestamp": aware(alert["timestamp"]),
        "source_ip": source_ip or "",
        "username": username or "",
        "evidence": [{
            "event_id": e["event_id"], "line_no": e["line_no"],
            "timestamp": e["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
            "event_type": e["event_type"], "username": e["username"] or "",
            "source_ip": e["source_ip"] or "", "message": (e["message"] or "")[:200],
        } for e in evidence_events],
        "mitre_id": technique,
        "mitre_name": alert.get("mitre_name", ""),
        "tactic": alert.get("tactic", ""),
        "mitre_explanation": info[2] if info else "",
    }


def severity_counts(alert_dicts):
    from .models import SEVERITIES
    counts = {name: 0 for name in SEVERITIES}
    for alert in alert_dicts:
        counts[alert["severity"]] += 1
    return counts


SAMPLES = {
    "csv": ("sample_logs.csv (original 408-event dataset)", "SAMPLE_CSV_PATH", "csv"),
    "auth": ("sample_auth.log (Linux auth.log demo)", "SAMPLE_AUTH_PATH", "auth"),
}


def run_sample(source):
    """Analyse the preloaded sample dataset IN MEMORY. Nothing is written to the database."""
    from django.http import Http404
    if source not in SAMPLES:
        raise Http404("Unknown sample")
    label, setting_name, log_format = SAMPLES[source]
    path = getattr(settings, setting_name)
    year = settings.SAMPLE_AUTH_YEAR if log_format == "auth" else None
    return label, run_engine(str(path), log_format, year)
