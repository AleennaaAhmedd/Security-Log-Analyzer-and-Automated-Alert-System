# allowlist.py  (Week 7)
# Purpose: business context. Some alerts are expected (for example the IT admin
# creating an account). The allowlist file lists them, so they do not become alerts.
# Nothing is deleted silently: suppressed alerts are returned and printed.
#
# allowlist.json example:
#   [{"rule": "R3", "entity": "it_admin", "reason": "approved IT administrator"}]
# "rule": "*" means every rule.

import json


def load_allowlist(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def apply_allowlist(alerts, allowlist):
    """Return (kept, suppressed). A suppressed alert gets an 'allowlist_reason'."""
    kept = []
    suppressed = []
    for alert in alerts:
        reason = None
        for entry in allowlist or []:
            if entry["rule"] in ("*", alert["rule_id"]) and entry["entity"] == alert["affected_entity"]:
                reason = entry.get("reason", "allowlisted")
                break
        if reason is None:
            kept.append(alert)
        else:
            alert["allowlist_reason"] = reason
            suppressed.append(alert)
    return kept, suppressed
