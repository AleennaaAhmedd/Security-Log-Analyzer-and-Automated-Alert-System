"""Builds report data (one dict) and writes it as JSON, CSV or PDF.
Personal reports come from a saved AnalysisRun of ONE user. Sample reports are built in memory
from the sample dataset and are never stored. The two never share code paths for data access."""
import csv
import io
import json
from xml.sax.saxutils import escape

from django.utils import timezone

from analyzer.models import SEVERITIES

RECOMMENDATIONS = {
    "R1": "Check the affected account. Enable account lockout or multi-factor authentication and review the source address.",
    "R2": "Treat the account as possibly compromised: reset the password, end active sessions and review what the account did after the login.",
    "R3": "Confirm that the account or privilege change was approved. If not, disable the account and investigate who made the change.",
    "R4": "Check whether the address is a scanner, bot or misconfigured service. Rate-limit or block it if it is not expected.",
    "R5": "Review which resources the user tried to reach. Confirm whether the user needs that access.",
    "R6": "Contact the user to confirm the login was theirs. Review other activity in the same session.",
    "R7": "Block or rate-limit the source address and check whether any of the targeted accounts logged in successfully.",
    "GM": "Do not click links or open attachments in the flagged e-mail. Verify the request with the sender through another channel, and report it as phishing in Gmail if it is not genuine.",
}


def _alert_dict(alert):
    return {
        "alert_id": alert.code, "title": alert.title, "severity": alert.severity, "rule_id": alert.rule_id,
        "rule_name": alert.rule_name, "timestamp": alert.timestamp.isoformat(timespec="seconds"),
        "source_ip": alert.source_ip, "account": alert.username, "description": alert.description,
        "status": alert.status, "mitre_id": alert.mitre_id, "mitre_name": alert.mitre_name,
        "tactic": alert.tactic, "evidence": alert.evidence,
    }


def _finish(data):
    counts = {name: 0 for name in SEVERITIES}
    rules = {}
    for alert in data["alerts"]:
        counts[alert["severity"]] += 1
        entry = rules.setdefault(alert["rule_id"], {"rule_id": alert["rule_id"],
                                                    "rule_name": alert["rule_name"], "count": 0})
        entry["count"] += 1
    data["alert_count"] = len(data["alerts"])
    data["severity_distribution"] = counts
    data["rules"] = sorted(rules.values(), key=lambda r: r["rule_id"])
    data["recommendations"] = [{"rule_id": r["rule_id"], "text": RECOMMENDATIONS.get(r["rule_id"], "")}
                               for r in data["rules"]]
    return data


def from_run(run):
    """Report for one saved analysis. The caller has already checked that run.user is the requester."""
    alerts = [_alert_dict(a) for a in run.alerts.all().order_by("severity_rank", "-timestamp")]
    data = {
        "scope": "personal", "report_title": "Security analysis report",
        "analysis_type": "Gmail analysis" if run.kind == "gmail" else "Log analysis (%s)" % (
            "CSV" if run.log_format == "csv" else "Linux auth.log"),
        "source_name": run.title, "owner": run.user.email,
        "generated_at": timezone.now().isoformat(timespec="seconds"),
        "analysis_time": run.analyzed_at.isoformat(timespec="seconds") if run.analyzed_at else "",
        "items_label": "e-mails" if run.kind == "gmail" else "events",
        "items_analyzed": run.items_analyzed, "rejected": run.rejected_count, "alerts": alerts,
    }
    if run.kind == "gmail":
        data["email_classes"] = {}
        for result in run.email_results.all():
            data["email_classes"][result.classification] = data["email_classes"].get(result.classification, 0) + 1
    return _finish(data)


def from_sample(source_label, result):
    """Report for the sample dataset, built in memory. No user, nothing saved."""
    alerts = []
    for number, fields in enumerate(result["alerts"], start=1):
        alerts.append({
            "alert_id": fields["engine_id"], "title": fields["title"], "severity": fields["severity"],
            "rule_id": fields["rule_id"], "rule_name": fields["rule_name"],
            "timestamp": fields["timestamp"].isoformat(timespec="seconds"),
            "source_ip": fields["source_ip"], "account": fields["username"],
            "description": fields["description"], "status": "n/a (demo)",
            "mitre_id": fields["mitre_id"], "mitre_name": fields["mitre_name"],
            "tactic": fields["tactic"], "evidence": fields["evidence"]})
    data = {
        "scope": "sample", "report_title": "Sample dataset report (demo)",
        "analysis_type": "Sample dataset: " + source_label, "source_name": source_label, "owner": "",
        "generated_at": timezone.now().isoformat(timespec="seconds"),
        "analysis_time": timezone.now().isoformat(timespec="seconds"),
        "items_label": "events", "items_analyzed": len(result["events"]),
        "rejected": len(result["rejected"]), "alerts": alerts,
    }
    return _finish(data)


# ------------------------------------------------------------------ writers
def to_json(data):
    return json.dumps(data, indent=2, ensure_ascii=False)


def safe_cell(value):
    """Stops spreadsheet formula injection: a text that starts with = + - @ becomes plain text."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(data):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["alert_id", "severity", "rule_id", "title", "timestamp", "source_ip", "account",
                     "status", "mitre_id", "mitre_name", "tactic", "description", "evidence_count"])
    for a in data["alerts"]:
        writer.writerow([safe_cell(v) for v in [
            a["alert_id"], a["severity"], a["rule_id"], a["title"], a["timestamp"], a["source_ip"],
            a["account"], a["status"], a["mitre_id"], a["mitre_name"], a["tactic"], a["description"],
            len(a["evidence"])]])
    return out.getvalue()


def to_pdf(data):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    small = styles["BodyText"].clone("small", fontSize=8, leading=10)

    def p(text, style=None):
        return Paragraph(escape(str(text)), style or styles["BodyText"])

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=1.6 * cm, rightMargin=1.6 * cm,
                            topMargin=1.6 * cm, bottomMargin=1.6 * cm, title=data["report_title"])
    story = [p(data["report_title"], styles["Title"])]
    info = [["Analysis type", data["analysis_type"]], ["Source", data["source_name"]],
            ["Analysis date", data["analysis_time"]], ["Report generated", data["generated_at"]],
            ["Total " + data["items_label"] + " analyzed", data["items_analyzed"]],
            ["Rejected rows", data["rejected"]], ["Alerts", data["alert_count"]]]
    if data["owner"]:
        info.insert(1, ["Owner", data["owner"]])
    if data["scope"] == "sample":
        info.insert(0, ["Scope", "DEMO: preloaded sample dataset, not personal data"])
    table = Table([[p(a), p(b)] for a, b in info], colWidths=[5 * cm, 12 * cm])
    table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story += [table, Spacer(1, 10), p("Severity distribution", styles["Heading2"])]
    dist = Table([list(data["severity_distribution"].keys()),
                  [str(v) for v in data["severity_distribution"].values()]])
    dist.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.grey), ("ALIGN", (0, 0), (-1, -1), "CENTER")]))
    story += [dist, Spacer(1, 10), p("Detection rules that fired", styles["Heading2"])]
    if data["rules"]:
        rows = [["Rule", "Name", "Alerts"]] + [[r["rule_id"], r["rule_name"], r["count"]] for r in data["rules"]]
        t = Table(rows, colWidths=[2 * cm, 11 * cm, 3 * cm])
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.grey)]))
        story.append(t)
    else:
        story.append(p("No alerts."))

    story += [Spacer(1, 10), p("Alerts and evidence", styles["Heading2"])]
    for a in data["alerts"][:200]:
        story.append(p("%s | %s | %s | %s" % (a["alert_id"], a["severity"], a["rule_id"], a["title"]),
                       styles["Heading4"]))
        lines = [a["description"], "Time: %s  Source IP: %s  Account: %s" % (
            a["timestamp"], a["source_ip"] or "-", a["account"] or "-")]
        if a["mitre_id"]:
            lines.append("MITRE ATT&CK: %s %s (%s)" % (a["mitre_id"], a["mitre_name"], a["tactic"]))
        for line in lines:
            story.append(p(line, small))
        for e in a["evidence"][:5]:
            if isinstance(e, dict):
                story.append(p("  evidence: " + " | ".join(str(e.get(k, "")) for k in e if e.get(k) != ""), small))
            else:
                story.append(p("  evidence: " + str(e), small))
    if len(data["alerts"]) > 200:
        story.append(p("... %d more alerts are in the CSV and JSON exports." % (len(data["alerts"]) - 200)))

    story += [Spacer(1, 10), p("Recommendations", styles["Heading2"])]
    for r in data["recommendations"]:
        story.append(p("%s: %s" % (r["rule_id"], r["text"]), small))
    doc.build(story)
    return buffer.getvalue()


FORMATS = {
    "json": (to_json, "application/json", "json"),
    "csv": (to_csv, "text/csv; charset=utf-8", "csv"),
    "pdf": (to_pdf, "application/pdf", "pdf"),
}
