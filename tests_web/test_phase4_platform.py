"""PHASE 4: user isolation, reports, notifications, dashboard pages, security tests."""
import csv
import io
import json
import os

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client

from analyzer.models import Alert, AnalysisRun
from dashboard.models import Notification
from reports import builders


# ======================= USER DATA ISOLATION (backend ownership checks) =======================
def other_user_urls(run, alert):
    return [("get", "/analyzer/run/%d/" % run.pk), ("post", "/analyzer/run/%d/analyze/" % run.pk),
            ("post", "/analyzer/run/%d/delete/" % run.pk), ("get", "/analyzer/alerts/%d/" % alert.pk),
            ("post", "/analyzer/alerts/%d/status/" % alert.pk), ("get", "/reports/run/%d/pdf/" % run.pk),
            ("get", "/reports/run/%d/csv/" % run.pk), ("get", "/reports/run/%d/json/" % run.pk)]


def test_bob_cannot_reach_any_object_of_alice(analysed_run, bob_client):
    alert = analysed_run.alerts.first()
    for method, url in other_user_urls(analysed_run, alert):
        response = getattr(bob_client, method)(url, {"status": "Resolved"} if "status" in url else {})
        assert response.status_code == 404, (method, url)
    alert.refresh_from_db()
    assert alert.status == "New" and AnalysisRun.objects.filter(pk=analysed_run.pk).exists()


def test_anonymous_cannot_reach_objects(analysed_run):
    alert = analysed_run.alerts.first()
    for method, url in other_user_urls(analysed_run, alert):
        response = getattr(Client(), method)(url)
        assert response.status_code == 302 and "/accounts/login/" in response.url, url


def test_bob_sees_none_of_alices_data_in_lists(analysed_run, bob_client):
    for url in ("/analyzer/alerts/", "/analyzer/history/", "/analyzer/", "/reports/", "/analyzer/mitre/", "/"):
        page = bob_client.get(url)
        assert page.status_code == 200
        assert analysed_run.title.encode() not in page.content or url == "/analyzer/sample/", url
        assert b"ALR-" not in page.content, url
    ctx = bob_client.get("/").context
    assert (ctx["alert_total"], ctx["log_analyses"], ctx["critical_high"]) == (0, 0, 0)


def test_two_users_can_analyse_the_same_file_independently(alice_client, bob_client, alice, bob, csv_upload):
    for client in (alice_client, bob_client):
        client.post("/analyzer/", {"file": csv_upload(), "log_format": "auto"})
    run_a, run_b = AnalysisRun.objects.get(user=alice), AnalysisRun.objects.get(user=bob)
    assert run_a.stored_name != run_b.stored_name
    alice_client.post("/analyzer/run/%d/analyze/" % run_a.pk)
    assert Alert.objects.filter(user=alice).count() == 19 and Alert.objects.filter(user=bob).count() == 0
    bob_client.post("/analyzer/run/%d/analyze/" % run_b.pk)
    alert = Alert.objects.filter(user=alice).first()
    bob_client.post("/analyzer/alerts/%d/status/" % alert.pk, {"status": "Resolved"})
    alert.refresh_from_db()
    assert alert.status == "New"                                    # Bob's request did not change Alice's alert
    assert Alert.objects.filter(user=bob).count() == 19


def test_every_alert_belongs_to_the_owner_of_its_run(analysed_run):
    assert not Alert.objects.exclude(user=analysed_run.user).exists()
    assert all(a.run.user_id == a.user_id for a in Alert.objects.select_related("run"))


def test_uploaded_files_are_stored_in_separate_user_folders(alice_client, bob_client, alice, bob, csv_upload):
    from django.conf import settings
    for c in (alice_client, bob_client):
        c.post("/analyzer/", {"file": csv_upload(), "log_format": "auto"})
    root = os.path.join(str(settings.MEDIA_ROOT), "uploads")
    assert os.listdir(os.path.join(root, str(alice.pk))) != os.listdir(os.path.join(root, str(bob.pk)))


def test_uploaded_files_are_not_served_as_static_files(alice_client, analysed_run):
    for url in ("/user_uploads/uploads/%d/%s" % (analysed_run.user_id, analysed_run.stored_name),
                "/media/%s" % analysed_run.stored_name, "/static/../user_uploads/"):
        assert alice_client.get(url).status_code == 404


def test_notifications_are_private(analysed_run, alice_client, bob_client, alice):
    note = Notification.objects.get(user=alice)
    assert bob_client.post("/notifications/%d/read/" % note.pk).status_code == 404
    note.refresh_from_db()
    assert note.is_read is False
    assert b"high-priority" not in bob_client.get("/notifications/").content
    alice_client.post("/notifications/%d/read/" % note.pk)
    note.refresh_from_db()
    assert note.is_read is True


def test_mark_all_read_only_affects_own(analysed_run, alice_client, bob_client, alice, bob):
    from dashboard.notifications import notify_user
    notify_user(bob, "bob note")
    alice_client.post("/notifications/read-all/")
    assert Notification.objects.get(user=bob).is_read is False
    assert not Notification.objects.filter(user=alice, is_read=False).exists()


def test_deleting_user_removes_their_data_only(analysed_run, bob, alice):
    from tests_web.conftest import make_message
    alice.delete()
    assert not Alert.objects.exists() and not AnalysisRun.objects.exists()


# ======================= SAMPLE DATASET vs PERSONAL (separation) =======================
def test_sample_reports_are_built_without_database_rows(alice_client):
    for fmt in ("pdf", "csv", "json"):
        r = alice_client.get("/reports/sample/csv/%s/" % fmt)
        assert r.status_code == 200
    assert not (Alert.objects.exists() or AnalysisRun.objects.exists() or Notification.objects.exists())


def test_sample_report_is_labelled_demo_and_has_no_owner(alice_client):
    data = json.loads(alice_client.get("/reports/sample/csv/json/").content)
    assert data["scope"] == "sample" and data["owner"] == "" and data["alert_count"] == 19
    assert "alice@example.com" not in json.dumps(data)


def test_sample_report_not_in_personal_report_list(alice_client, analysed_run):
    alice_client.get("/reports/sample/csv/pdf/")
    page = alice_client.get("/reports/")
    assert b"sample_logs.csv" in page.content            # her own upload has the same file name...
    assert page.content.count(b"/reports/run/") == 3     # ...but only her one run (pdf/csv/json) is listed


def test_unknown_sample_or_format_is_404(alice_client, analysed_run):
    assert alice_client.get("/reports/sample/zzz/pdf/").status_code == 404
    assert alice_client.get("/reports/sample/csv/exe/").status_code == 404
    assert alice_client.get("/reports/run/%d/docx/" % analysed_run.pk).status_code == 404


def test_report_of_not_analysed_upload_is_404(alice_client, alice, csv_upload):
    alice_client.post("/analyzer/", {"file": csv_upload(), "log_format": "auto"})
    run = AnalysisRun.objects.get(user=alice)
    assert alice_client.get("/reports/run/%d/pdf/" % run.pk).status_code == 404


# ======================= REPORTS =======================
def test_pdf_report_is_a_real_pdf(alice_client, analysed_run):
    r = alice_client.get("/reports/run/%d/pdf/" % analysed_run.pk)
    assert r.status_code == 200 and r["Content-Type"] == "application/pdf" and r.content.startswith(b"%PDF")
    assert "attachment" in r["Content-Disposition"] and len(r.content) > 3000


def test_json_report_contents(alice_client, analysed_run):
    data = json.loads(alice_client.get("/reports/run/%d/json/" % analysed_run.pk).content)
    assert data["scope"] == "personal" and data["owner"] == "alice@example.com"
    assert data["items_analyzed"] == 408 and data["alert_count"] == 19
    assert data["severity_distribution"]["High"] == 7 and set(data["severity_distribution"]) == {
        "Critical", "High", "Medium", "Low", "Informational"}
    assert [r["rule_id"] for r in data["rules"]] == ["R1", "R2", "R3", "R4", "R5", "R6"]
    first = data["alerts"][0]
    for key in ("alert_id", "title", "severity", "rule_id", "timestamp", "source_ip", "account",
                "description", "status", "mitre_id", "evidence"):
        assert key in first
    assert data["recommendations"] and data["analysis_type"] == "Log analysis (CSV)"


def test_csv_report_rows(alice_client, analysed_run):
    rows = list(csv.reader(io.StringIO(alice_client.get("/reports/run/%d/csv/" % analysed_run.pk).content.decode())))
    assert rows[0][:3] == ["alert_id", "severity", "rule_id"] and len(rows) == 20


def test_csv_report_blocks_formula_injection():
    assert builders.safe_cell("=HYPERLINK(\"http://x\")") == "'=HYPERLINK(\"http://x\")"
    assert builders.safe_cell("+1+1") == "'+1+1" and builders.safe_cell("@SUM(A1)") == "'@SUM(A1)"
    assert builders.safe_cell("normal text") == "normal text" and builders.safe_cell(None) == ""


def test_pdf_survives_markup_in_data(alice, analysed_run):
    alert = analysed_run.alerts.first()
    alert.description = "<b>unclosed <i>markup & ampersand </font>"
    alert.save()
    assert builders.to_pdf(builders.from_run(analysed_run)).startswith(b"%PDF")


def test_gmail_report(alice_client, alice, connected, fake_client, messages_factory):
    from gmailsec.services import analyze_mailbox
    msgs = [messages_factory("p", "URGENT verify your account", '"PayPal" <a@paypa1-secure.com>',
                             text="verify your account http://paypa1-secure.com/x", auth="mx; spf=fail; dkim=fail")]
    run = analyze_mailbox(alice, connected, client=fake_client(msgs))
    data = json.loads(alice_client.get("/reports/run/%d/json/" % run.pk).content)
    assert data["analysis_type"] == "Gmail analysis" and data["items_label"] == "e-mails"
    assert sum(data["email_classes"].values()) == 1 and data["recommendations"][0]["rule_id"] == "GM"
    assert alice_client.get("/reports/run/%d/pdf/" % run.pk).content.startswith(b"%PDF")


# ======================= DASHBOARD =======================
def test_overview_counts_are_the_users_own(analysed_run, alice_client):
    ctx = alice_client.get("/").context
    assert ctx["alert_total"] == 19 and ctx["log_analyses"] == 1 and ctx["critical_high"] == 7
    assert ctx["open_alerts"] == 19 and ctx["connection"] is None
    assert b"severityChart" in alice_client.get("/").content


def test_overview_empty_state(alice_client):
    page = alice_client.get("/")
    assert page.status_code == 200 and b"No alerts yet" in page.content


def test_every_navigation_link_works(alice_client, analysed_run):
    page = alice_client.get("/").content.decode()
    import re
    links = set(re.findall(r'href="(/[^"#]*)"', page))
    assert {"/analyzer/sample/", "/analyzer/", "/gmail/", "/analyzer/alerts/", "/analyzer/mitre/", "/reports/",
            "/analyzer/history/", "/accounts/settings/", "/notifications/"} <= links
    for link in links:
        if link.startswith("/static/"):
            continue
        assert alice_client.get(link).status_code == 200, link


def test_every_button_targets_an_existing_post_route(alice_client, analysed_run):
    import re
    for page in ("/analyzer/run/%d/" % analysed_run.pk, "/gmail/", "/accounts/settings/", "/notifications/"):
        html = alice_client.get(page).content.decode()
        for action in re.findall(r'<form[^>]*method="post"[^>]*action="([^"]+)"', html):
            from django.urls import resolve
            resolve(action)                                  # raises Resolver404 for a dead button


def test_static_assets_are_served(alice_client):
    from django.contrib.staticfiles import finders
    for path in ("css/app.css", "js/charts.js", "js/chart.umd.js"):
        assert finders.find(path), path


# ======================= SECURITY =======================
def test_csrf_is_enforced_on_state_changing_requests(alice, analysed_run):
    c = Client(enforce_csrf_checks=True)
    c.force_login(alice)
    alert = analysed_run.alerts.first()
    for url in ("/analyzer/alerts/%d/status/" % alert.pk, "/analyzer/run/%d/delete/" % analysed_run.pk,
                "/gmail/disconnect/", "/gmail/connect/", "/accounts/logout/", "/notifications/read-all/"):
        assert c.post(url, {"status": "Resolved"}).status_code == 403, url
    assert AnalysisRun.objects.filter(pk=analysed_run.pk).exists()


def test_csrf_enforced_on_login_and_register(db):
    c = Client(enforce_csrf_checks=True)
    assert c.post("/accounts/login/", {"username": "a@b.com", "password": "x"}).status_code == 403
    assert c.post("/accounts/register/", {"email": "a@b.com"}).status_code == 403


def test_xss_in_uploaded_file_name_and_log_content(alice_client, alice):
    body = (b"timestamp,source,event_type,username,source_ip,message\n"
            b"2026-03-02 10:00:00,x,LOGIN_FAILED,<script>alert(1)</script>,1.2.3.4,<img src=x onerror=alert(2)>\n" * 6)
    alice_client.post("/analyzer/", {"file": SimpleUploadedFile("<script>alert(3)</script>.csv", body), "log_format": "auto"})
    run = AnalysisRun.objects.get(user=alice)
    alice_client.post("/analyzer/run/%d/analyze/" % run.pk)
    alert = run.alerts.first()
    pages = [alice_client.get(u).content for u in ("/analyzer/run/%d/" % run.pk, "/analyzer/alerts/%d/" % alert.pk,
                                                    "/analyzer/alerts/", "/analyzer/history/", "/")]
    for page in pages:
        assert b"<script>alert" not in page and b"<img src=x" not in page
    assert b"&lt;script&gt;" in pages[0]


def test_sql_injection_strings_are_harmless(analysed_run, alice_client):
    for q in ("' OR 1=1 --", "'; DROP TABLE analyzer_alert; --", "%' UNION SELECT * FROM accounts_user --"):
        r = alice_client.get("/analyzer/alerts/", {"q": q, "rule": q, "status": q, "severity": q})
        assert r.status_code == 200
    assert Alert.objects.count() == 19


def test_security_headers_present(alice_client):
    r = alice_client.get("/")
    assert "default-src 'self'" in r["Content-Security-Policy"] and "script-src 'self'" in r["Content-Security-Policy"]
    assert r["X-Frame-Options"] == "DENY" and r["X-Content-Type-Options"] == "nosniff"
    assert r["Cache-Control"] == "no-store" and r["Referrer-Policy"] == "same-origin"


def test_no_inline_scripts_or_event_handlers_in_pages(alice_client, analysed_run):
    import re
    for url in ("/", "/analyzer/", "/analyzer/run/%d/" % analysed_run.pk, "/gmail/", "/analyzer/alerts/", "/analyzer/history/"):
        html = alice_client.get(url).content.decode()
        assert not re.search(r"<script(?![^>]*(src=|type=\"application/json\"))[^>]*>", html), url
        assert not re.search(r"\son(click|submit|load|error)=", html), url


def test_secrets_are_not_hardcoded():
    import pathlib
    root = pathlib.Path(__file__).resolve().parent.parent
    bad = ("GOCSPX-", "AIza", "client_secret\": \"", "-----BEGIN PRIVATE KEY-----")
    for folder in ("secplatform", "accounts", "analyzer", "gmailsec", "reports", "dashboard", "templates"):
        for path in (root / folder).rglob("*"):
            if "__pycache__" in path.parts:
                continue
            if path.is_file() and path.suffix in (".py", ".html", ".txt"):
                text = path.read_text(encoding="utf-8", errors="ignore")
                assert not any(b in text for b in bad), path
    assert (root / ".env.example").is_file(), ".env.example is missing in the project root"
    gitignore = root / ".gitignore"
    assert gitignore.is_file(), ".gitignore is missing in the project root: %s" % gitignore
    assert ".env" in gitignore.read_text(encoding="utf-8", errors="ignore").splitlines()


def test_settings_refuse_to_start_without_secret_key():
    import subprocess, sys
    env = {k: v for k, v in os.environ.items() if k not in ("DJANGO_SECRET_KEY", "DJANGO_DEBUG")}
    env["DJANGO_SKIP_DOTENV"] = "1"          # ignore the real .env file of the developer
    done = subprocess.run([sys.executable, "-c", "import secplatform.settings"], capture_output=True, text=True,
                          env=env, cwd=os.path.join(os.path.dirname(__file__), ".."))
    assert done.returncode != 0 and "DJANGO_SECRET_KEY" in done.stderr


def test_login_required_for_downloads_even_with_guessed_ids(analysed_run):
    c = Client()
    for fmt in ("pdf", "csv", "json"):
        assert c.get("/reports/run/%d/%s/" % (analysed_run.pk, fmt)).status_code == 302


def test_http_methods_are_restricted(alice_client, analysed_run):
    assert alice_client.get("/analyzer/run/%d/analyze/" % analysed_run.pk).status_code == 405
    assert alice_client.get("/analyzer/run/%d/delete/" % analysed_run.pk).status_code == 405
    assert alice_client.post("/reports/run/%d/pdf/" % analysed_run.pk).status_code == 405
    assert alice_client.get("/gmail/disconnect/").status_code == 405
