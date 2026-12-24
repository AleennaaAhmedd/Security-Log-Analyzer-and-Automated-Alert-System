"""Models shared by the log analyzer and the Gmail module.
EVERY row has an owner (user). Views always filter by request.user."""
from django.conf import settings
from django.db import models

SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}     # 0 = most severe
STATUSES = ["New", "Investigating", "Resolved", "False Positive"]


class AnalysisRun(models.Model):
    LOG, GMAIL = "log", "gmail"
    KIND_CHOICES = [(LOG, "Log analysis"), (GMAIL, "Gmail analysis")]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="runs")
    kind = models.CharField(max_length=10, choices=KIND_CHOICES)
    title = models.CharField(max_length=200)                      # file name or "Gmail analysis"
    log_format = models.CharField(max_length=10, blank=True)      # csv / auth
    stored_name = models.CharField(max_length=80, blank=True)     # random name on disk
    file_size = models.PositiveIntegerField(default=0)
    year = models.PositiveIntegerField(null=True, blank=True)     # auth.log lines have no year
    status = models.CharField(max_length=12, default="uploaded")  # uploaded / analyzed / failed
    created_at = models.DateTimeField(auto_now_add=True)
    analyzed_at = models.DateTimeField(null=True, blank=True)
    items_analyzed = models.PositiveIntegerField(default=0)       # events or e-mails
    rejected_count = models.PositiveIntegerField(default=0)
    error = models.CharField(max_length=300, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["user", "kind", "-created_at"])]

    def __str__(self):
        return "%s #%s" % (self.kind, self.pk)

    def severity_counts(self):
        counts = {name: 0 for name in SEVERITIES}
        for row in self.alerts.values("severity").annotate(n=models.Count("id")):
            counts[row["severity"]] = row["n"]
        return counts


class Alert(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="alerts")
    run = models.ForeignKey(AnalysisRun, on_delete=models.CASCADE, related_name="alerts")
    engine_id = models.CharField(max_length=20, blank=True)       # ALERT-0001 of the detection engine
    rule_id = models.CharField(max_length=10)                     # R1..R7 or GM (Gmail)
    rule_name = models.CharField(max_length=100)
    title = models.CharField(max_length=200)
    description = models.TextField()
    severity = models.CharField(max_length=15)
    severity_rank = models.PositiveSmallIntegerField(default=4)
    timestamp = models.DateTimeField()
    source_ip = models.CharField(max_length=64, blank=True)
    username = models.CharField(max_length=200, blank=True)       # affected account or sender
    evidence = models.JSONField(default=list)
    mitre_id = models.CharField(max_length=12, blank=True)
    mitre_name = models.CharField(max_length=100, blank=True)
    tactic = models.CharField(max_length=60, blank=True)
    mitre_explanation = models.TextField(blank=True)
    mitre_extra = models.JSONField(default=list)                  # more techniques [[id, name], ...]
    status = models.CharField(max_length=15, default="New")
    note = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["severity_rank", "-timestamp"]
        indexes = [models.Index(fields=["user", "status"]), models.Index(fields=["user", "severity_rank"])]

    def save(self, *args, **kwargs):
        self.severity_rank = SEVERITY_RANK.get(self.severity, 4)
        super().save(*args, **kwargs)

    @property
    def code(self):
        return "ALR-%06d" % self.pk
