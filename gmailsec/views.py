import logging
from datetime import timezone as dt_timezone

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from analyzer.models import AnalysisRun
from . import oauth
from .crypto import decrypt, encrypt
from .models import EmailResult, GmailConnection
from .services import analyze_mailbox

log = logging.getLogger(__name__)
CLASSES = ["Potentially Malicious", "Phishing", "Suspicious", "Safe"]


@login_required
@require_GET
def home(request):
    connection = GmailConnection.objects.filter(user=request.user).first()
    runs = AnalysisRun.objects.filter(user=request.user, kind=AnalysisRun.GMAIL)[:10]
    run_id = request.GET.get("run")
    run = (get_object_or_404(AnalysisRun, pk=run_id, user=request.user, kind=AnalysisRun.GMAIL)
           if run_id else runs[0] if runs else None)
    wanted = request.GET.get("class", "")
    results = EmailResult.objects.filter(user=request.user, run=run) if run else EmailResult.objects.none()
    summary = {name: results.filter(classification=name).count() for name in CLASSES}
    if wanted in CLASSES:
        results = results.filter(classification=wanted)
    return render(request, "gmailsec/home.html", {
        "connection": connection, "runs": runs, "run": run, "results": results[:200], "summary": summary,
        "classes": CLASSES, "wanted": wanted, "configured": oauth.is_configured()})


@login_required
@require_POST
def connect(request):
    if not oauth.is_configured():
        messages.error(request, "Google OAuth is not configured. Follow the Gmail setup steps in the README.")
        return redirect("gmailsec:home")
    return redirect(oauth.start_authorization(request.session))


@login_required
@require_GET
def callback(request):
    """Google sends the user back here. The state must match the one stored in THIS user's session."""
    if request.GET.get("error"):
        messages.warning(request, "Gmail access was not granted. Nothing was connected.")
        request.session.pop("gmail_oauth_state", None)
        return redirect("gmailsec:home")
    state = request.GET.get("state", "")
    if not oauth.state_is_valid(request.session, state):
        messages.error(request, "The connection request could not be verified (invalid state). Please try again.")
        return redirect("gmailsec:home")
    code = request.GET.get("code")
    if not code:
        messages.error(request, "Google did not return an authorization code.")
        return redirect("gmailsec:home")
    try:
        creds = oauth.exchange_code(request.session, state, code)
        granted = set(creds.scopes or [])
        if not set(oauth.settings.GOOGLE_SCOPES) <= granted:
            messages.error(request, "The read-only Gmail permission was not granted, so analysis is not possible.")
            return redirect("gmailsec:home")
        from .client import GmailClient
        google_email = GmailClient(creds).profile_email()
    except Exception as error:
        log.warning("OAuth callback failed: %s", error)
        messages.error(request, "Connecting Gmail failed. Please try again.")
        return redirect("gmailsec:home")

    existing = GmailConnection.objects.filter(user=request.user).first()
    refresh = creds.refresh_token or (decrypt(existing.refresh_token_enc) if existing else "")
    GmailConnection.objects.update_or_create(user=request.user, defaults={
        "google_email": google_email, "refresh_token_enc": encrypt(refresh),
        "access_token_enc": encrypt(creds.token or ""), "token_expiry": (
            timezone.make_aware(creds.expiry, dt_timezone.utc) if creds.expiry and timezone.is_naive(creds.expiry)
            else creds.expiry),
        "scopes": " ".join(granted), "needs_reconnect": False})
    messages.success(request, "Gmail account %s connected (read-only)." % google_email)
    return redirect("gmailsec:home")


@login_required
@require_POST
def disconnect(request):
    connection = GmailConnection.objects.filter(user=request.user).first()
    if connection is None:
        messages.info(request, "No Gmail account is connected.")
        return redirect("gmailsec:home")
    revoked = oauth.revoke_token(decrypt(connection.refresh_token_enc) or decrypt(connection.access_token_enc))
    connection.delete()                                  # stored tokens are deleted in every case
    messages.success(request, "Gmail disconnected and stored tokens deleted." + (
        "" if revoked else " Google could not be reached to revoke the token; you can also remove access at "
                           "myaccount.google.com/permissions."))
    return redirect("gmailsec:home")


@login_required
@require_POST
def analyze(request):
    connection = GmailConnection.objects.filter(user=request.user).first()
    if connection is None:
        messages.error(request, "Connect Gmail first.")
        return redirect("gmailsec:home")
    run = analyze_mailbox(request.user, connection)
    if run.status == "failed":
        messages.error(request, run.error)
        return redirect("gmailsec:home")
    messages.success(request, "%d e-mails analysed." % run.items_analyzed)
    return redirect("%s?run=%d" % (request.path.replace("analyze/", ""), run.pk))


@login_required
@require_GET
def result_detail(request, pk):
    result = get_object_or_404(EmailResult, pk=pk, user=request.user)
    return render(request, "gmailsec/result_detail.html", {"result": result})
