# pipeline.py  (Week 7)
# Purpose: the shared steps used by main.py and watch.py, so the code exists only once.
#   load_events -> run rules -> allowlist -> alert IDs -> MITRE labels

from alerts import add_alert_ids
from allowlist import apply_allowlist
from auth_parser import parse_auth_log
from log_parser import parse_log
from mitre import add_mitre
from rules import run_all_rules


def load_events(path, log_format="csv", year=None):
    """Read a log file. log_format is 'csv' (our format) or 'auth' (Linux auth.log)."""
    if log_format == "csv":
        return parse_log(path)
    if log_format == "auth":
        return parse_auth_log(path, year)
    raise ValueError("Unknown log format: " + str(log_format))


def analyze(events, config, allowlist=None):
    """Run the rules. Return (alerts, suppressed)."""
    alerts = run_all_rules(events, config)
    alerts, suppressed = apply_allowlist(alerts, allowlist)
    add_alert_ids(alerts)
    add_mitre(alerts)
    return alerts, suppressed
