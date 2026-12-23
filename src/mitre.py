# mitre.py  (Week 7)
# Purpose: add the MITRE ATT&CK technique to an alert.
# This is a CONTEXT label: it says which technique the alert resembles.
# It is not proof that the attacker really used that technique.
# R4 (volume) and R5 (access denied) have no clear single technique, so they get no label.

MITRE = {
    "R1": ("T1110", "Brute Force", "Credential Access"),
    "R2": ("T1110", "Brute Force", "Credential Access"),
    "R3": ("T1136", "Create Account", "Persistence"),
    "R6": ("T1078", "Valid Accounts", "Initial Access"),
    "R7": ("T1110.003", "Password Spraying", "Credential Access"),
}


def add_mitre(alerts):
    """Put mitre_id, mitre_name and tactic into every alert (empty text if no label)."""
    for alert in alerts:
        technique, name, tactic = MITRE.get(alert["rule_id"], ("", "", ""))
        # R3 also covers adding a user to the admin group (T1098)
        if alert["rule_id"] == "R3" and "ADDED_TO_ADMIN_GROUP" in alert["reason"]:
            technique, name, tactic = "T1098", "Account Manipulation", "Persistence"
        alert["mitre_id"] = technique
        alert["mitre_name"] = name
        alert["tactic"] = tactic
    return alerts
