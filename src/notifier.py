# notifier.py  (Week 7)
# Purpose: automatic notification for important alerts.
#   1) always: append a line to a notification log file
#   2) optional: send an e-mail, only if these environment variables are set:
#      ALERT_SMTP_HOST, ALERT_SMTP_PORT, ALERT_EMAIL_FROM, ALERT_EMAIL_TO
#      (and ALERT_SMTP_USER / ALERT_SMTP_PASSWORD if the server needs a login)
# Passwords are never written in the code or in the repository.

import os
import smtplib
from datetime import datetime
from email.message import EmailMessage

LEVEL = {"Low": 1, "Medium": 2, "High": 3}


def select_alerts(alerts, min_severity="High"):
    """Only the alerts at or above the chosen severity."""
    return [a for a in alerts if LEVEL[a["severity"]] >= LEVEL[min_severity]]


def write_log(alerts, path):
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(path, "a", encoding="utf-8") as f:
        for a in alerts:
            f.write("%s | NOTIFY | %s | %s | %s | %s | %s\n" % (
                now, a["alert_id"], a["severity"], a["rule_id"], a["affected_entity"], a["reason"]))


def send_email(alerts):
    """Send one e-mail. Return True if sent, False if e-mail is not configured."""
    host = os.environ.get("ALERT_SMTP_HOST")
    sender = os.environ.get("ALERT_EMAIL_FROM")
    receiver = os.environ.get("ALERT_EMAIL_TO")
    if not (host and sender and receiver):
        return False
    message = EmailMessage()
    message["Subject"] = "[Security Log Analyzer] %d new alert(s)" % len(alerts)
    message["From"] = sender
    message["To"] = receiver
    message.set_content("\n".join("%s | %s | %s | %s | %s" % (
        a["alert_id"], a["severity"], a["rule_id"], a["affected_entity"], a["reason"])
        for a in alerts))
    with smtplib.SMTP(host, int(os.environ.get("ALERT_SMTP_PORT", "587"))) as server:
        server.starttls()
        user = os.environ.get("ALERT_SMTP_USER")
        if user:
            server.login(user, os.environ.get("ALERT_SMTP_PASSWORD", ""))
        server.send_message(message)
    return True


def notify(alerts, min_severity="High", log_path="output/notifications.log"):
    """Notify about important alerts. Return how many alerts were notified."""
    chosen = select_alerts(alerts, min_severity)
    if not chosen:
        return 0
    write_log(chosen, log_path)
    try:
        send_email(chosen)
    except Exception as error:                  # a mail problem must not stop the analyzer
        print("Warning: e-mail could not be sent:", error)
    return len(chosen)
