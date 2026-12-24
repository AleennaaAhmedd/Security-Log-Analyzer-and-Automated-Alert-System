from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from analyzer.models import SEVERITIES, Alert, AnalysisRun
from gmailsec.models import EmailResult, GmailConnection


@login_required
def overview(request):
    """Every number on this page comes from the logged-in user's own rows."""
    user = request.user
    alerts = Alert.objects.filter(user=user)
    sev = {name: 0 for name in SEVERITIES}
    for row in alerts.values("severity").annotate(n=Count("id")):
        sev[row["severity"]] = row["n"]
    by_rule = list(alerts.values("rule_id").annotate(n=Count("id")).order_by("rule_id"))
    open_statuses = ["New", "Investigating"]
    context = {
        "log_analyses": AnalysisRun.objects.filter(user=user, kind="log", status="analyzed").count(),
        "gmail_analyses": AnalysisRun.objects.filter(user=user, kind="gmail", status="analyzed").count(),
        "alert_total": alerts.count(),
        "open_alerts": alerts.filter(status__in=open_statuses).count(),
        "critical_high": sev["Critical"] + sev["High"],
        "suspicious_emails": EmailResult.objects.filter(user=user).exclude(classification="Safe").count(),
        "connection": GmailConnection.objects.filter(user=user).first(),
        "recent_alerts": alerts.select_related("run")[:6],
        "recent_runs": AnalysisRun.objects.filter(user=user)[:6],
        "sev": sev,
        "chart_severity": {"labels": list(sev.keys()), "values": list(sev.values())},
        "chart_rules": {"labels": [r["rule_id"] for r in by_rule], "values": [r["n"] for r in by_rule]},
    }
    return render(request, "dashboard/overview.html", context)


@login_required
def notifications_page(request):
    notes = request.user.notifications.all()[:100]
    return render(request, "dashboard/notifications.html", {"notes": notes})


@login_required
@require_POST
def notification_read(request, pk):
    note = get_object_or_404(request.user.notifications, pk=pk)
    note.is_read = True
    note.save(update_fields=["is_read"])
    return redirect(note.link or "dashboard:notifications")


@login_required
@require_POST
def notifications_read_all(request):
    request.user.notifications.filter(is_read=False).update(is_read=True)
    messages.success(request, "All notifications marked as read.")
    return redirect("dashboard:notifications")
