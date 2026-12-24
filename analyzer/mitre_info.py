"""MITRE ATT&CK catalogue used by the platform.
Rule mappings come from src/mitre.py (Version 2). Gmail techniques are added here.
Only techniques that really fit the detected behaviour are assigned. The label is context, not proof."""
from mitre import MITRE as RULE_TECHNIQUES      # src/mitre.py

CATALOG = {
    "T1110": ("Brute Force", "Credential Access",
              "The attacker guesses passwords again and again to get into an account."),
    "T1110.003": ("Password Spraying", "Credential Access",
                  "The attacker tries a few common passwords against many accounts, "
                  "so each single account shows only a few failures."),
    "T1136": ("Create Account", "Persistence",
              "The attacker creates a new account to keep access to the system."),
    "T1098": ("Account Manipulation", "Persistence",
              "The attacker changes an account (for example adds it to an admin group) to keep or increase access."),
    "T1078": ("Valid Accounts", "Initial Access",
              "The attacker uses a real account. A login at an unusual hour can be a sign of this."),
    "T1566": ("Phishing", "Initial Access",
              "The attacker sends a deceptive message to trick the receiver."),
    "T1566.001": ("Spearphishing Attachment", "Initial Access",
                  "The deceptive message carries a risky attachment."),
    "T1566.002": ("Spearphishing Link", "Initial Access",
                  "The deceptive message contains a link to a fake or harmful web page."),
    "T1598": ("Phishing for Information", "Reconnaissance",
              "The message tries to make the receiver give away sensitive information."),
    "T1656": ("Impersonation", "Defense Evasion",
              "The sender pretends to be a trusted person or company."),
}

RULE_DESCRIPTIONS = {
    "R1": "Repeated failed logins for one user inside a time window",
    "R2": "Successful login after repeated failed logins",
    "R3": "Privileged account change (new user, admin group, privilege change)",
    "R4": "Unusual activity volume from one IP address",
    "R5": "Repeated access denied for one user",
    "R6": "Successful login outside normal working hours",
    "R7": "Password spraying: one IP fails against many different users",
    "GM": "Gmail risk analysis: sender, wording, links, headers and attachments",
}


def describe(technique_id):
    """Return (name, tactic, explanation) or None for an unknown id."""
    entry = CATALOG.get(technique_id)
    return entry if entry else None


def rule_table():
    """Rows for the MITRE page: which rule maps to which technique."""
    rows = []
    for rule_id in ["R1", "R2", "R3", "R4", "R5", "R6", "R7"]:
        technique = RULE_TECHNIQUES.get(rule_id)
        if rule_id == "R3":
            ids = ["T1136", "T1098"]
        else:
            ids = [technique[0]] if technique else []
        rows.append({"rule": rule_id, "description": RULE_DESCRIPTIONS[rule_id],
                     "techniques": [(i, CATALOG[i][0]) for i in ids]})
    rows.append({"rule": "GM", "description": RULE_DESCRIPTIONS["GM"],
                 "techniques": [(i, CATALOG[i][0]) for i in
                                ["T1566", "T1566.001", "T1566.002", "T1598", "T1656"]]})
    return rows
