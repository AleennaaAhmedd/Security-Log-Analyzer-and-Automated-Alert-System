"""Gmail analysis for ONE user: fetch, analyse, save results and alerts under that user."""
import logging

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from analyzer import mitre_info
from analyzer.models import Alert, AnalysisRun
from dashboard.notifications import notify_user

from .client import ReconnectNeeded, client_for
from .detector import analyze_email
from .models import EmailResult

log = logging.getLogger(__name__)
TITLES = {"Suspicious": "Suspicious e-mail", "Phishing": "Possible phishing e-mail",
          "Potentially Malicious": "Potentially malicious e-mail"}


def analyze_mailbox(user, connection, client=None, max_messages=None):
    """Return the finished AnalysisRun. `client` can be replaced in tests."""
    max_messages = min(max_messages or settings.GMAIL_MAX_MESSAGES, 100)
    run = AnalysisRun.objects.create(user=user, kind=AnalysisRun.GMAIL, status="running",
                                     title="Gmail analysis (%s)" % connection.google_email)
    try:
        client = client or client_for(connection)
        ids = client.list_message_ids(max_messages)
        parsed = []
        skipped = 0
        for message_id in ids:
            try:
                parsed.append(client.get_message(message_id))
            except ReconnectNeeded:
                raise
            except Exception as error:                      # one bad message must not stop the run
                skipped += 1
                log.warning("could not read message %s: %s", message_id, error)
    except ReconnectNeeded as error:
        run.status, run.error = "failed", "Please reconnect Gmail. " + str(error)
        run.save()
        return run
    except Exception as error:
        log.exception("Gmail analysis failed")
        if "401" in str(error) or "invalid_grant" in str(error):
            connection.needs_reconnect = True
            connection.save(update_fields=["needs_reconnect"])
        run.status, run.error = "failed", "Gmail could not be read: " + str(error)[:200]
        run.save()
        return run

    flagged = 0
    with transaction.atomic():
        for message in parsed:
            verdict = analyze_email(message)
            result = EmailResult.objects.create(
                user=user, run=run, gmail_id=message["id"], subject=message["subject"][:300],
                sender=message["from"][:300], received_at=message["received_at"],
                classification=verdict["classification"], score=verdict["score"], severity=verdict["severity"],
                reasons=verdict["reasons"], indicators=verdict["indicators"], recommendation=verdict["recommendation"])
            if verdict["classification"] == "Safe":
                continue
            flagged += 1
            result.alert = make_alert(user, run, message, verdict)
            result.save(update_fields=["alert"])
        run.status = "analyzed"
        run.analyzed_at = timezone.now()
        run.items_analyzed = len(parsed)
        run.rejected_count = skipped
        run.save()

    counts = run.severity_counts()
    if counts["Critical"] + counts["High"]:
        notify_user(user, "%d possible phishing e-mail(s) found" % (counts["Critical"] + counts["High"]),
                    "Open Gmail Security to see why they were flagged. Do not click their links.",
                    level="High", link="/gmail/")
    return run


def make_alert(user, run, message, verdict):
    ids = verdict["techniques"]
    primary = ids[0] if ids else ""
    info = mitre_info.describe(primary) if primary else None
    extra = [[t, mitre_info.CATALOG[t][0]] for t in ids[1:]]
    subject = message["subject"] or "(no subject)"
    return Alert.objects.create(
        user=user, run=run, rule_id="GM", rule_name="Gmail risk analysis",
        title="%s: %s" % (TITLES[verdict["classification"]], subject[:120]),
        description="; ".join(verdict["reasons"][:6]) or "Risk score %d" % verdict["score"],
        severity=verdict["severity"], timestamp=message["received_at"] or timezone.now(),
        source_ip="", username=verdict["sender"],
        evidence=[{"indicator": i["label"], "detail": i["detail"], "points": i["points"]}
                  for i in verdict["indicators"]],
        mitre_id=primary, mitre_name=info[0] if info else "", tactic=info[1] if info else "",
        mitre_explanation=info[2] if info else "", mitre_extra=extra)
