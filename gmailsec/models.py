from django.conf import settings
from django.db import models


class GmailConnection(models.Model):
    """One Gmail connection per platform user. Tokens are stored ENCRYPTED, never the Gmail password."""
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="gmail")
    google_email = models.EmailField()
    refresh_token_enc = models.TextField(blank=True)
    access_token_enc = models.TextField(blank=True)
    token_expiry = models.DateTimeField(null=True, blank=True)
    scopes = models.CharField(max_length=300, blank=True)
    needs_reconnect = models.BooleanField(default=False)      # token expired or access revoked
    connected_at = models.DateTimeField(auto_now_add=True)


class EmailResult(models.Model):
    """The result for ONE analysed e-mail. The body and attachments are NOT stored, only the findings."""
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="email_results")
    run = models.ForeignKey("analyzer.AnalysisRun", on_delete=models.CASCADE, related_name="email_results")
    gmail_id = models.CharField(max_length=64)
    subject = models.CharField(max_length=300, blank=True)
    sender = models.CharField(max_length=300, blank=True)
    received_at = models.DateTimeField(null=True, blank=True)
    classification = models.CharField(max_length=30)          # Safe / Suspicious / Phishing / Potentially Malicious
    score = models.PositiveSmallIntegerField(default=0)
    severity = models.CharField(max_length=15, default="Informational")
    reasons = models.JSONField(default=list)
    indicators = models.JSONField(default=list)               # [{"code","label","detail","points"}]
    recommendation = models.TextField(blank=True)
    alert = models.OneToOneField("analyzer.Alert", null=True, blank=True, on_delete=models.SET_NULL,
                                 related_name="email_result")

    class Meta:
        ordering = ["-score", "-received_at"]
        indexes = [models.Index(fields=["user", "classification"])]
