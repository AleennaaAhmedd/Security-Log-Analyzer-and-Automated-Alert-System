import itertools
from datetime import datetime

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_POST

from . import engine, mitre_info
from .forms import AlertFilterForm, StatusForm, UploadForm
from .models import SEVERITIES, STATUSES, Alert, AnalysisRun
from .services import analyze_run
from .validators import UploadError, clean_display_name, private_path, save_private_file, validate_upload


# ------------------------------------------------------------------ personal log analyzer
@login_required
def log_home(request):
    form = UploadForm(request.POST or None, request.FILES or None)
    if request.method == "POST" and form.is_valid():
        upload = form.cleaned_data["file"]
        try:
            log_format, raw = validate_upload(upload, form.cleaned_data.get("log_format") or "auto")
        except UploadError as error:
            form.add_error("file", str(error))
        else:
            run = AnalysisRun.objects.create(
                user=request.user, kind=AnalysisRun.LOG, title=clean_display_name(upload.name),
                log_format=log_format, file_size=len(raw),
                stored_name=save_private_file(request.user, log_format, raw),
                year=form.cleaned_data.get("year") or datetime.now().year)
            messages.success(request, "File accepted. Check the preview, then run the analysis.")
            return redirect("analyzer:run_detail", pk=run.pk)
    runs = AnalysisRun.objects.filter(user=request.user, kind=AnalysisRun.LOG)[:20]
    return render(request, "analyzer/log_home.html", {"form": form, "runs": runs})


def preview_lines(run, limit=15):
    try:
        with open(private_path(run), encoding="utf-8-sig", errors="replace") as f:
            return [line.rstrip("\n")[:300] for line in itertools.islice(f, limit)]
    except OSError:
        return []


@login_required
def run_detail(request, pk):
    run = get_object_or_404(AnalysisRun, pk=pk, user=request.user)       # other users get 404
    alerts = run.alerts.all()
    return render(request, "analyzer/run_detail.html", {
        "run": run, "alerts": alerts, "counts": run.severity_counts() if run.status == "analyzed" else {},
        "preview": preview_lines(run) if run.kind == AnalysisRun.LOG else [],
    })


@login_required
@require_POST
def run_analyze(request, pk):
    run = get_object_or_404(AnalysisRun, pk=pk, user=request.user, kind=AnalysisRun.LOG)
    analyze_run(run)
    if run.status == "failed":
        messages.error(request, "Analysis failed: " + run.error)
    else:
        messages.success(request, "Analysis finished: %d alert(s)." % run.alerts.count())
    return redirect("analyzer:run_detail", pk=run.pk)


@login_required
@require_POST
def run_delete(request, pk):
    run = get_object_or_404(AnalysisRun, pk=pk, user=request.user)
    if run.kind == AnalysisRun.LOG and run.stored_name:
        import os
        try:
            os.remove(private_path(run))
        except OSError:
            pass
    run.delete()                                   # alerts and e-mail results are deleted with it
    messages.success(request, "Analysis deleted.")
    return redirect("analyzer:history")


# ------------------------------------------------------------------ sample dataset (separate, read-only)
@login_required
def sample_home(request):
    source = request.GET.get("source", "csv")
    label, _setting, _fmt = engine.SAMPLES.get(source, engine.SAMPLES["csv"])
    source = source if source in engine.SAMPLES else "csv"
    path = getattr(settings, engine.SAMPLES[source][1])
    with open(path, encoding="utf-8") as f:
        preview = [line.rstrip("\n") for line in itertools.islice(f, 12)]
    context = {"source": source, "label": label, "preview": preview, "result": None,
               "sources": [(k, v[0]) for k, v in engine.SAMPLES.items()]}
    if request.method == "POST":               # "Run demo analysis": computed now, never saved
        label, result = engine.run_sample(source)
        counts = engine.severity_counts(result["alerts"])
        context.update(result=result, counts=counts, alerts=result["alerts"],
                       events=len(result["events"]), rejected=len(result["rejected"]))
    context["rules"] = mitre_info.rule_table()
    return render(request, "analyzer/sample.html", context)


# ------------------------------------------------------------------ alerts
@login_required
@require_GET
def alert_list(request):
    form = AlertFilterForm(request.GET)
    alerts = Alert.objects.filter(user=request.user)
    if form.is_valid():
        d = form.cleaned_data
        if d["severity"]:
            alerts = alerts.filter(severity=d["severity"])
        if d["status"]:
            alerts = alerts.filter(status=d["status"])
        if d["rule"]:
            alerts = alerts.filter(rule_id=d["rule"])
        if d["source"]:
            alerts = alerts.filter(run__kind=d["source"])
        if d["q"]:
            q = d["q"]
            alerts = alerts.filter(Q(title__icontains=q) | Q(description__icontains=q) |
                                   Q(username__icontains=q) | Q(source_ip__icontains=q))
    page = Paginator(alerts.select_related("run"), 25).get_page(request.GET.get("page"))
    rules = Alert.objects.filter(user=request.user).values_list("rule_id", flat=True).distinct().order_by("rule_id")
    return render(request, "analyzer/alert_list.html", {"form": form, "page": page, "rules": rules,
                                                          "query": request.GET.urlencode()})


@login_required
def alert_detail(request, pk):
    alert = get_object_or_404(Alert, pk=pk, user=request.user)
    return render(request, "analyzer/alert_detail.html", {
        "alert": alert, "statuses": STATUSES, "extra": alert.mitre_extra})


@login_required
@require_POST
def alert_status(request, pk):
    alert = get_object_or_404(Alert, pk=pk, user=request.user)
    form = StatusForm(request.POST)
    if form.is_valid():
        alert.status = form.cleaned_data["status"]
        alert.note = form.cleaned_data["note"]
        alert.save(update_fields=["status", "note", "updated_at"])
        messages.success(request, "Status updated to %s." % alert.status)
    else:
        messages.error(request, "Invalid status.")
    return redirect("analyzer:alert_detail", pk=alert.pk)


# ------------------------------------------------------------------ MITRE and history
@login_required
@require_GET
def mitre_page(request):
    seen = {}
    for alert in Alert.objects.filter(user=request.user).exclude(mitre_id=""):
        entry = seen.setdefault(alert.mitre_id, {"id": alert.mitre_id, "name": alert.mitre_name,
                                                 "tactic": alert.tactic, "explanation": alert.mitre_explanation,
                                                 "rules": set(), "count": 0})
        entry["rules"].add(alert.rule_id)
        entry["count"] += 1
    detected = sorted(seen.values(), key=lambda e: -e["count"])
    for entry in detected:
        entry["rules"] = sorted(entry["rules"])
    unlabeled = Alert.objects.filter(user=request.user, mitre_id="").count()
    return render(request, "analyzer/mitre.html", {"detected": detected, "rule_table": mitre_info.rule_table(),
                                                    "unlabeled": unlabeled})


@login_required
@require_GET
def history(request):
    runs = AnalysisRun.objects.filter(user=request.user)
    kind = request.GET.get("kind")
    if kind in (AnalysisRun.LOG, AnalysisRun.GMAIL):
        runs = runs.filter(kind=kind)
    return render(request, "analyzer/history.html", {"runs": runs[:200], "kind": kind or ""})
