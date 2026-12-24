"""PHASE 3: Gmail OAuth (mocked Google), token handling, e-mail analysis, isolation of Gmail data."""
import base64
import re
from types import SimpleNamespace
from unittest import mock

import pytest
from django.conf import settings as dj_settings

from analyzer.models import Alert, AnalysisRun
from dashboard.models import Notification
from gmailsec import client as gclient
from gmailsec import oauth
from gmailsec.client import ReconnectNeeded, parse_api_message
from gmailsec.crypto import decrypt
from gmailsec.detector import analyze_email, registered_domain
from gmailsec.models import EmailResult, GmailConnection
from gmailsec.services import analyze_mailbox
from tests_web.conftest import make_message

GOOD_AUTH = "mx.google.com; dkim=pass header.i=@example.org; spf=pass smtp.mailfrom=example.org; dmarc=pass (p=NONE)"
BAD_AUTH = "mx.google.com; dkim=fail header.i=@paypa1-secure.com; spf=softfail smtp.mailfrom=x.com; dmarc=fail"


# =============================== detection logic ===============================
def test_normal_mail_is_safe():
    verdict = analyze_email(make_message(auth=GOOD_AUTH))
    assert verdict["classification"] == "Safe" and verdict["severity"] == "Informational"
    assert verdict["techniques"] == []


def test_real_looking_security_notice_from_google_is_not_flagged():
    msg = make_message(subject="Security alert", sender="Google <no-reply@accounts.google.com>",
                       text="A new sign-in on Windows. If this was you, you don't need to do anything.",
                       html='<a href="https://accounts.google.com/AccountChooser">Check activity</a>',
                       auth="mx.google.com; dkim=pass; spf=pass; dmarc=pass")
    assert analyze_email(msg)["classification"] == "Safe"


def test_classic_phishing_is_detected_with_reasons():
    msg = make_message(
        subject="URGENT: verify your account", sender='"PayPal Support" <security@paypa1-secure.com>',
        text="Your account has been suspended. Verify your account now: http://paypa1-secure.com/login "
             "Send your password and OTP.",
        html='<a href="http://paypa1-secure.com/login">https://www.paypal.com/signin</a>', auth=BAD_AUTH,
        reply_to="help@mailbox.top")
    v = analyze_email(msg)
    assert v["classification"] == "Phishing" and v["severity"] == "High" and v["score"] >= 45
    labels = {i["label"] for i in v["indicators"]}
    assert {"Possible impersonation", "Lookalike sender domain", "Lookalike link domain",
            "Misleading link text", "Reply-To differs from From", "DKIM check: fail", "DMARC check: fail"} <= labels
    assert v["reasons"] and all(isinstance(r, str) and r for r in v["reasons"])
    assert "not proof" in v["recommendation"]                       # honest wording
    assert v["techniques"][0] == "T1566.002" and "T1656" in v["techniques"] and "T1598" in v["techniques"]


def test_dangerous_attachment_gives_potentially_malicious():
    msg = make_message(subject="Invoice", sender="Accounts <billing@unknown-vendor.xyz>",
                       text="Payment overdue. See attached.", auth="mx.google.com; spf=softfail; dkim=none",
                       attachments=[{"filename": "Invoice_2026.pdf.exe", "mime": "application/x-msdownload", "size": 9000}])
    v = analyze_email(msg)
    assert v["classification"] == "Potentially Malicious" and v["severity"] == "Critical"
    labels = {i["label"] for i in v["indicators"]}
    assert "Dangerous attachment type" in labels and "Double file extension" in labels
    assert v["techniques"][0] == "T1566.001"


def test_macro_document_and_archive_are_rated_by_risk():
    macro = analyze_email(make_message(attachments=[{"filename": "report.docm", "mime": "application/vnd.ms-word", "size": 1}],
                                       text="Please enable content. Urgent, act now. Verify your account."))
    assert "Macro-enabled document" in {i["label"] for i in macro["indicators"]}
    archive = analyze_email(make_message(attachments=[{"filename": "photos.zip", "mime": "application/zip", "size": 1}]))
    assert archive["classification"] == "Safe" and archive["score"] == 10      # an archive alone is not enough


def test_lookalike_via_free_mail_display_name():
    v = analyze_email(make_message(sender="Microsoft Account Team <msaccount.support@gmail.com>",
                                   text="Verify your account today. Send your password and OTP."))
    assert "Possible impersonation" in {i["label"] for i in v["indicators"]}
    assert v["classification"] in ("Suspicious", "Phishing")


def test_misleading_link_text_and_ip_link():
    msg = make_message(html='<a href="http://203.0.113.9/login">https://www.google.com/account</a>',
                       text="Click to confirm your password")
    labels = {i["label"] for i in analyze_email(msg)["indicators"]}
    assert "Link to an IP address" in labels and "Misleading link text" in labels


def test_link_with_at_sign_and_shortener_and_punycode():
    msg = make_message(text="Open http://google.com@evil.example/x and https://bit.ly/abc and http://xn--pple-43d.com/")
    labels = {i["label"] for i in analyze_email(msg)["indicators"]}
    assert {"Link with '@' trick", "Shortened link", "Punycode link"} <= labels


def test_official_domains_are_not_lookalikes():
    for url in ("https://www.paypal.com/x", "https://accounts.google.com/", "https://mail.amazonses.com/t"):
        labels = {i["label"] for i in analyze_email(make_message(text="see " + url))["indicators"]}
        assert "Lookalike link domain" not in labels and "Brand name inside another domain" not in labels, url


def test_brand_inside_other_domain():
    labels = {i["label"] for i in analyze_email(make_message(text="go to http://paypal.com.secure-login.xyz/"))["indicators"]}
    assert "Brand name inside another domain" in labels or "Lookalike link domain" in labels


def test_authentication_results_are_read():
    ok = analyze_email(make_message(auth=GOOD_AUTH))
    assert ok["authentication"] == {"dkim": "pass", "spf": "pass", "dmarc": "pass"}
    bad = analyze_email(make_message(auth="mx.google.com; spf=fail; dkim=fail; dmarc=fail"))
    assert bad["authentication"]["dmarc"] == "fail" and bad["score"] >= 45
    via_spf_header = analyze_email(make_message(auth="", spf_header="fail (domain does not designate)"))
    assert via_spf_header["authentication"] == {"spf": "fail"}


def test_missing_auth_headers_are_not_punished():
    v = analyze_email(make_message(auth=""))
    assert v["authentication"] == {} and v["score"] == 0


def test_auth_failures_alone_do_not_claim_phishing():
    v = analyze_email(make_message(auth="mx.google.com; spf=fail; dkim=fail; dmarc=fail"))
    assert v["classification"] == "Suspicious"          # no phishing wording or link: only a suspicion
    assert v["techniques"] == []                        # and no invented MITRE technique


def test_reply_to_and_return_path_mismatch():
    labels = {i["label"] for i in analyze_email(make_message(reply_to="x@other-domain.org", return_path="<b@bulk.io>"))["indicators"]}
    assert {"Reply-To differs from From", "Return-Path differs from From"} <= labels


def test_sensitive_information_request_maps_to_t1598():
    v = analyze_email(make_message(text="Please reply with your CNIC and credit card number to confirm your account."))
    assert "T1598" in v["techniques"]


def test_registered_domain_helper():
    assert registered_domain("mail.google.com") == "google.com"
    assert registered_domain("a.b.example.co.uk") == "example.co.uk"
    assert registered_domain("x.fbr.gov.pk") == "fbr.gov.pk"


def test_detector_never_touches_network_or_files(monkeypatch):
    import socket
    monkeypatch.setattr(socket.socket, "connect", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network used")))
    monkeypatch.setattr("builtins.open", lambda *a, **k: (_ for _ in ()).throw(AssertionError("file used")))
    analyze_email(make_message(html='<a href="http://evil.example/">http://good.example/</a>',
                               attachments=[{"filename": "a.exe", "mime": "x", "size": 1}]))


# =============================== Gmail API parsing and read-only guarantee ===============================
def b64(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def test_parse_api_message_lists_attachments_without_downloading():
    resource = {"id": "abc", "internalDate": "1766224800000", "payload": {
        "mimeType": "multipart/mixed",
        "headers": [{"name": "From", "value": "A <a@b.com>"}, {"name": "Subject", "value": "Hi"},
                    {"name": "Authentication-Results", "value": "mx.google.com; spf=pass"},
                    {"name": "Received", "value": "one"}, {"name": "Received", "value": "two"}],
        "parts": [{"mimeType": "text/plain", "filename": "", "body": {"data": b64("plain body")}},
                  {"mimeType": "text/html", "filename": "", "body": {"data": b64("<p>html</p>")}},
                  {"mimeType": "application/pdf", "filename": "x.pdf", "body": {"attachmentId": "ATT1", "size": 1234}}]}}
    m = parse_api_message(resource)
    assert m["subject"] == "Hi" and m["from"] == "A <a@b.com>" and m["text"] == "plain body" and m["html"] == "<p>html</p>"
    assert m["attachments"] == [{"filename": "x.pdf", "mime": "application/pdf", "size": 1234}]
    assert m["received_count"] == 2 and m["received_at"].year == 2025 and "spf=pass" in m["authentication_results"]


def test_client_code_is_read_only():
    source = open(gclient.__file__, encoding="utf-8").read()
    for forbidden in (".send(", ".delete(", ".trash(", ".modify(", ".batchModify(", ".insert(", ".import_(", ".untrash(",
                      ".attachments()"):
        assert forbidden not in source, forbidden
    assert dj_settings.GOOGLE_SCOPES == ["https://www.googleapis.com/auth/gmail.readonly"]


# =============================== OAuth flow ===============================
def fake_flow(scopes=None, refresh="REFRESH-TOKEN-123", token="ACCESS-TOKEN-456"):
    creds = SimpleNamespace(token=token, refresh_token=refresh, expiry=None,
                            scopes=scopes if scopes is not None else dj_settings.GOOGLE_SCOPES)
    flow = mock.Mock()
    flow.authorization_url.return_value = ("https://accounts.google.com/o/oauth2/auth?state=STATE123", "STATE123")
    flow.code_verifier = "verifier"
    flow.credentials = creds
    return flow


def test_connect_redirects_to_google_and_stores_state(alice_client):
    with mock.patch.object(oauth, "build_flow", return_value=fake_flow()):
        r = alice_client.post("/gmail/connect/")
    assert r.status_code == 302 and r.url.startswith("https://accounts.google.com/")
    assert alice_client.session["gmail_oauth_state"] == "STATE123"


def test_connect_requires_post_and_login(client, alice_client):
    assert alice_client.get("/gmail/connect/").status_code == 405
    assert client.post("/gmail/connect/").status_code == 302


def test_connect_without_google_config_gives_clear_message(alice_client, settings):
    settings.GOOGLE_CLIENT_ID = ""
    r = alice_client.post("/gmail/connect/", follow=True)
    assert b"not configured" in r.content


def callback(client, state="STATE123", code="CODE", flow=None, email="alice.real@gmail.com", extra=""):
    session = client.session
    session["gmail_oauth_state"] = "STATE123"
    session["gmail_oauth_verifier"] = "verifier"
    session.save()
    flow = flow or fake_flow()
    with mock.patch.object(oauth, "build_flow", return_value=flow), \
            mock.patch("gmailsec.client.GmailClient") as gc:
        gc.return_value.profile_email.return_value = email
        return client.get("/gmail/callback/?state=%s&code=%s%s" % (state, code, extra), follow=True), flow


def test_callback_connects_gmail_and_encrypts_tokens(alice_client, alice):
    response, flow = callback(alice_client)
    conn = GmailConnection.objects.get(user=alice)
    assert conn.google_email == "alice.real@gmail.com" and conn.needs_reconnect is False
    assert "REFRESH-TOKEN-123" not in conn.refresh_token_enc and "ACCESS-TOKEN-456" not in conn.access_token_enc
    assert decrypt(conn.refresh_token_enc) == "REFRESH-TOKEN-123" and decrypt(conn.access_token_enc) == "ACCESS-TOKEN-456"
    flow.fetch_token.assert_called_once_with(code="CODE")
    assert b"connected (read-only)" in response.content


def test_tokens_are_encrypted_in_the_database_file_level(alice_client, alice):
    callback(alice_client)
    from django.db import connection
    with connection.cursor() as cur:
        cur.execute("SELECT refresh_token_enc, access_token_enc FROM gmailsec_gmailconnection")
        row = cur.fetchone()
    assert all("TOKEN" not in value for value in row)


def test_callback_rejects_wrong_state(alice_client, alice):
    response, flow = callback(alice_client, state="WRONG")
    assert not GmailConnection.objects.exists() and b"invalid state" in response.content
    flow.fetch_token.assert_not_called()


def test_callback_without_prior_state_is_rejected(alice_client):
    with mock.patch.object(oauth, "build_flow", return_value=fake_flow()) as bf:
        r = alice_client.get("/gmail/callback/?state=STATE123&code=CODE", follow=True)
    assert not GmailConnection.objects.exists() and b"invalid state" in r.content
    bf.assert_not_called()


def test_state_cannot_be_reused(alice_client):
    callback(alice_client)
    GmailConnection.objects.all().delete()
    with mock.patch.object(oauth, "build_flow", return_value=fake_flow()):
        r = alice_client.get("/gmail/callback/?state=STATE123&code=CODE", follow=True)
    assert not GmailConnection.objects.exists() and b"invalid state" in r.content


def test_state_of_another_users_session_does_not_work(alice_client, bob_client, alice, bob):
    """Bob cannot finish a connection that Alice started, because the state lives in each user's own session."""
    with mock.patch.object(oauth, "build_flow", return_value=fake_flow()):
        alice_client.post("/gmail/connect/")
        r = bob_client.get("/gmail/callback/?state=STATE123&code=CODE", follow=True)
    assert not GmailConnection.objects.exists() and b"invalid state" in r.content


def test_user_denies_access_on_google_page(alice_client):
    session = alice_client.session
    session["gmail_oauth_state"] = "STATE123"
    session.save()
    r = alice_client.get("/gmail/callback/?error=access_denied&state=STATE123", follow=True)
    assert not GmailConnection.objects.exists() and b"was not granted" in r.content


def test_missing_readonly_scope_is_refused(alice_client):
    response, _ = callback(alice_client, flow=fake_flow(scopes=["openid"]))
    assert not GmailConnection.objects.exists() and b"permission was not granted" in response.content


def test_failed_token_exchange_shows_error(alice_client):
    flow = fake_flow()
    flow.fetch_token.side_effect = Exception("invalid_grant")
    response, _ = callback(alice_client, flow=flow)
    assert not GmailConnection.objects.exists() and b"Connecting Gmail failed" in response.content


def test_reconnect_keeps_old_refresh_token_if_google_sends_none(alice_client, alice, connected):
    callback(alice_client, flow=fake_flow(refresh=None))
    assert decrypt(GmailConnection.objects.get(user=alice).refresh_token_enc) == "refresh-secret"


def test_disconnect_revokes_and_deletes_tokens(alice_client, alice, connected):
    with mock.patch("gmailsec.oauth.requests.post", return_value=SimpleNamespace(status_code=200)) as post:
        r = alice_client.post("/gmail/disconnect/", follow=True)
    assert not GmailConnection.objects.filter(user=alice).exists()
    assert post.call_args.kwargs["params"] == {"token": "refresh-secret"}
    assert b"tokens deleted" in r.content


def test_disconnect_deletes_tokens_even_if_google_is_unreachable(alice_client, alice, connected):
    import requests
    with mock.patch("gmailsec.oauth.requests.post", side_effect=requests.ConnectionError()):
        r = alice_client.post("/gmail/disconnect/", follow=True)
    assert not GmailConnection.objects.filter(user=alice).exists() and b"myaccount.google.com/permissions" in r.content


def test_disconnect_only_affects_own_connection(alice_client, bob_client, alice, bob, connected):
    from gmailsec.crypto import encrypt
    GmailConnection.objects.create(user=bob, google_email="bob@gmail.com", refresh_token_enc=encrypt("r2"))
    with mock.patch("gmailsec.oauth.requests.post", return_value=SimpleNamespace(status_code=200)):
        alice_client.post("/gmail/disconnect/")
    assert GmailConnection.objects.filter(user=bob).exists() and not GmailConnection.objects.filter(user=alice).exists()


# =============================== token expiry / revoked access ===============================
def test_revoked_token_marks_reconnect_needed(alice, connected):
    from google.auth.exceptions import RefreshError
    with mock.patch("google.oauth2.credentials.Credentials.refresh", side_effect=RefreshError("invalid_grant")):
        with pytest.raises(ReconnectNeeded):
            gclient.build_credentials(connected)
    connected.refresh_from_db()
    assert connected.needs_reconnect is True


def test_expired_access_token_is_refreshed_and_stored_encrypted(alice, connected):
    def fake_refresh(self, request):
        from datetime import datetime, timedelta, timezone
        self.token = "NEW-ACCESS"
        self.expiry = datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(hours=1)
    with mock.patch("google.oauth2.credentials.Credentials.refresh", fake_refresh):
        creds = gclient.build_credentials(connected)
    connected.refresh_from_db()
    assert creds.token == "NEW-ACCESS" and decrypt(connected.access_token_enc) == "NEW-ACCESS"
    assert "NEW-ACCESS" not in connected.access_token_enc and connected.token_expiry is not None


def test_analysis_with_expired_authorization_fails_cleanly(alice_client, alice, connected):
    with mock.patch("gmailsec.services.client_for", side_effect=ReconnectNeeded("revoked")):
        r = alice_client.post("/gmail/analyze/", follow=True)
    run = AnalysisRun.objects.get(user=alice, kind="gmail")
    assert run.status == "failed" and "reconnect" in run.error.lower() and b"reconnect" in r.content.lower()


# =============================== analysis service and views ===============================
def sample_mailbox():
    return [
        make_message("ok1", "Lunch?", "Sam <sam@example.org>", auth=GOOD_AUTH),
        make_message("ph1", "URGENT: verify your account", '"PayPal Support" <security@paypa1-secure.com>',
                     text="Your account has been suspended. Verify your account: http://paypa1-secure.com/login",
                     html='<a href="http://paypa1-secure.com/login">https://www.paypal.com</a>', auth=BAD_AUTH),
        make_message("mal1", "Invoice", "Billing <b@vendor.xyz>", text="Payment overdue",
                     attachments=[{"filename": "scan.pdf.exe", "mime": "application/x-msdownload", "size": 5}],
                     auth="mx.google.com; spf=fail"),
    ]


def test_service_saves_results_and_alerts_for_the_owner(alice, connected, fake_client):
    client = fake_client(sample_mailbox())
    run = analyze_mailbox(alice, connected, client=client)
    assert run.status == "analyzed" and run.items_analyzed == 3 and run.user == alice
    classes = dict(EmailResult.objects.filter(run=run).values_list("gmail_id", "classification"))
    assert classes == {"ok1": "Safe", "ph1": "Phishing", "mal1": "Potentially Malicious"}
    alerts = Alert.objects.filter(run=run)
    assert alerts.count() == 2 and all(a.user == alice and a.rule_id == "GM" for a in alerts)
    assert {a.severity for a in alerts} == {"High", "Critical"}
    mal = alerts.get(severity="Critical")
    assert mal.mitre_id == "T1566.001" and mal.mitre_explanation and "scan.pdf.exe" in mal.description
    assert [c[0] for c in client.calls].count("get") == 3 and all(c[0] in ("list", "get") for c in client.calls)
    assert Notification.objects.filter(user=alice, title__contains="phishing").exists()


def test_bodies_and_attachments_are_not_stored(alice, connected, fake_client):
    msg = make_message("ph1", "Hi", text="SECRET-BODY-TEXT-12345", attachments=[{"filename": "a.zip", "mime": "x", "size": 1}])
    analyze_mailbox(alice, connected, client=fake_client([msg]))
    result = EmailResult.objects.get()
    dump = str(result.__dict__) + str(result.indicators) + str(result.reasons)
    assert "SECRET-BODY-TEXT-12345" not in dump


def test_one_unreadable_message_does_not_stop_the_run(alice, connected, fake_client):
    client = fake_client(sample_mailbox())
    original = client.get_message
    client.get_message = lambda mid: (_ for _ in ()).throw(RuntimeError("boom")) if mid == "ok1" else original(mid)
    run = analyze_mailbox(alice, connected, client=client)
    assert run.status == "analyzed" and run.items_analyzed == 2 and run.rejected_count == 1


def test_analyze_button_works_end_to_end_with_fake_google(alice_client, alice, connected, fake_client):
    with mock.patch("gmailsec.services.client_for", return_value=fake_client(sample_mailbox())):
        r = alice_client.post("/gmail/analyze/", follow=True)
    assert r.status_code == 200 and b"Phishing" in r.content and b"Potentially Malicious" in r.content
    page = alice_client.get("/gmail/?run=%d&class=Phishing" % AnalysisRun.objects.get().pk)
    assert b"URGENT: verify your account" in page.content and b"Lunch?" not in page.content


def test_result_page_explains_why(alice_client, alice, connected, fake_client):
    analyze_mailbox(alice, connected, client=fake_client(sample_mailbox()))
    result = EmailResult.objects.get(gmail_id="ph1")
    page = alice_client.get("/gmail/result/%d/" % result.pk)
    assert b"Why was this e-mail flagged?" in page.content and b"Lookalike sender domain" in page.content
    assert b"Recommended action" in page.content and b"not proof" in page.content


def test_gmail_alerts_appear_in_alert_list_and_filters(alice_client, alice, connected, fake_client):
    analyze_mailbox(alice, connected, client=fake_client(sample_mailbox()))
    ctx = alice_client.get("/analyzer/alerts/?source=gmail&severity=Critical").context
    assert ctx["page"].paginator.count == 1
    alert = Alert.objects.get(severity="Critical")
    assert b"scan.pdf.exe" in alice_client.get("/analyzer/alerts/%d/" % alert.pk).content
    alice_client.post("/analyzer/alerts/%d/status/" % alert.pk, {"status": "False Positive"})
    alert.refresh_from_db()
    assert alert.status == "False Positive"


def test_analyze_without_connection(alice_client):
    r = alice_client.post("/gmail/analyze/", follow=True)
    assert b"Connect Gmail first" in r.content and AnalysisRun.objects.count() == 0


def test_max_messages_is_capped(alice, connected, fake_client):
    many = [make_message("m%d" % i) for i in range(150)]
    run = analyze_mailbox(alice, connected, client=fake_client(many), max_messages=1000)
    assert run.items_analyzed == 100


# =============================== Gmail data isolation ===============================
def test_gmail_data_is_isolated_between_users(alice_client, bob_client, alice, bob, connected, fake_client):
    analyze_mailbox(alice, connected, client=fake_client(sample_mailbox()))
    result = EmailResult.objects.get(gmail_id="ph1")
    run = AnalysisRun.objects.get(kind="gmail")
    alert = Alert.objects.filter(user=alice).first()
    assert bob_client.get("/gmail/result/%d/" % result.pk).status_code == 404
    assert bob_client.get("/gmail/?run=%d" % run.pk).status_code == 404
    assert bob_client.get("/analyzer/alerts/%d/" % alert.pk).status_code == 404
    assert bob_client.get("/reports/run/%d/pdf/" % run.pk).status_code == 404
    page = bob_client.get("/gmail/")
    assert b"alice.real@gmail.com" not in page.content and b"paypa1-secure" not in page.content
    assert b"Not connected" in bob_client.get("/").content
    assert bob_client.get("/").context["suspicious_emails"] == 0


def test_stored_user_is_never_taken_from_request(alice_client, bob, alice, connected, fake_client):
    with mock.patch("gmailsec.services.client_for", return_value=fake_client(sample_mailbox())):
        alice_client.post("/gmail/analyze/", {"user": bob.pk, "user_id": bob.pk})
    assert not EmailResult.objects.filter(user=bob).exists() and EmailResult.objects.filter(user=alice).count() == 3


def test_html_in_subject_is_escaped(alice_client, alice, connected, fake_client):
    evil = make_message("x1", '<script>alert(1)</script> URGENT verify your account', '"PayPal" <a@evil.xyz>',
                        text="verify your account immediately http://evil.xyz/")
    analyze_mailbox(alice, connected, client=fake_client([evil]))
    run = AnalysisRun.objects.get()
    page = alice_client.get("/gmail/?run=%d" % run.pk).content
    assert b"<script>alert(1)</script>" not in page and b"&lt;script&gt;" in page
