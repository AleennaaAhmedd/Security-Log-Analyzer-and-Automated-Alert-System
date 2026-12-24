"""PHASE 2: uploads, validation, R1-R7 through the platform, alerts, MITRE, history, sample separation."""
import json
import os

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.conf import settings as dj_settings

from analyzer.models import Alert, AnalysisRun
from dashboard.models import Notification
from tests_web.conftest import read_bytes


def upload(client, name, content, **extra):
    return client.post("/analyzer/", dict({"file": SimpleUploadedFile(name, content), "log_format": "auto"}, **extra))


# ---------- upload validation ----------
@pytest.mark.parametrize("name,content,message", [
    ("evil.exe", b"MZ....", b"File type not allowed"),
    ("data.csv", b"", b"file is empty"),
    ("data.csv", b"   \n  \n", b"no content"),
    ("data.csv", b"timestamp,event_type\n\x00\x01\x02", b"binary or corrupted"),
    ("data.csv", b"\xff\xfe\xfa\xfb\xfc", b"not valid UTF-8"),
    ("data.csv", b"time,type\n1,2\n", b"Missing required column"),
    ("data.csv", b"timestamp,event_type\n", b"no data rows"),
    ("page.html", b"<html></html>", b"File type not allowed"),
])
def test_invalid_uploads_are_refused(alice_client, alice, name, content, message):
    response = upload(alice_client, name, content)
    assert response.status_code == 200 and message in response.content
    assert AnalysisRun.objects.filter(user=alice).count() == 0


def test_too_large_upload_is_refused(alice_client, alice, settings):
    settings.MAX_UPLOAD_BYTES = 200
    response = upload(alice_client, "big.csv", b"timestamp,event_type\n" + b"2026-01-01 10:00:00,LOGIN_FAILED\n" * 20)
    assert b"too large" in response.content and not AnalysisRun.objects.exists()


def test_csv_format_needs_csv_extension(alice_client, alice):
    r = alice_client.post("/analyzer/", {"file": SimpleUploadedFile("x.log", b"a"), "log_format": "csv"})
    assert b"must have the .csv extension" in r.content


def test_valid_csv_upload_creates_private_run_and_file(alice_client, alice, csv_upload):
    response = alice_client.post("/analyzer/", {"file": csv_upload(), "log_format": "auto"})
    run = AnalysisRun.objects.get(user=alice)
    assert response.status_code == 302 and response.url == "/analyzer/run/%d/" % run.pk
    assert run.status == "uploaded" and run.log_format == "csv" and run.alerts.count() == 0
    path = os.path.join(str(dj_settings.MEDIA_ROOT), "uploads", str(alice.pk), run.stored_name)
    assert os.path.isfile(path) and run.stored_name.endswith(".csv") and "sample" not in run.stored_name


def test_path_traversal_in_file_name_is_harmless(alice_client, alice):
    upload(alice_client, "../../../etc/passwd.csv", b"timestamp,event_type\n2026-01-01 10:00:00,LOGIN_FAILED\n")
    run = AnalysisRun.objects.get(user=alice)
    assert "/" not in run.title and ".." not in run.title and "/" not in run.stored_name
    folder = os.path.join(str(dj_settings.MEDIA_ROOT), "uploads", str(alice.pk))
    assert run.stored_name in os.listdir(folder)


def test_preview_is_shown_before_analysis(alice_client, csv_upload):
    alice_client.post("/analyzer/", {"file": csv_upload(), "log_format": "auto"})
    run = AnalysisRun.objects.get()
    page = alice_client.get("/analyzer/run/%d/" % run.pk)
    assert b"timestamp,source,event_type" in page.content and b"Run analysis" in page.content


# ---------- analysis results (R1 to R7 are preserved) ----------
def test_engine_config_still_has_all_rules():
    config = json.load(open(dj_settings.RULES_CONFIG_PATH, encoding="utf-8"))
    assert [k for k in config if k.startswith("R")] == ["R1", "R2", "R3", "R4", "R5", "R6", "R7"]


def test_csv_analysis_matches_version2_results(analysed_run):
    alerts = analysed_run.alerts.all()
    assert analysed_run.items_analyzed == 408 and alerts.count() == 19
    by_rule = {}
    for a in alerts:
        by_rule[a.rule_id] = by_rule.get(a.rule_id, 0) + 1
    assert by_rule == {"R1": 5, "R2": 2, "R3": 4, "R4": 2, "R5": 3, "R6": 3}
    counts = analysed_run.severity_counts()
    assert (counts["High"], counts["Medium"], counts["Low"]) == (7, 7, 5)


def test_auth_log_analysis_includes_r7(alice_client, alice, auth_upload):
    alice_client.post("/analyzer/", {"file": auth_upload(), "log_format": "auto", "year": 2026})
    run = AnalysisRun.objects.get(user=alice)
    assert run.log_format == "auth" and run.year == 2026
    alice_client.post("/analyzer/run/%d/analyze/" % run.pk)
    run.refresh_from_db()
    assert run.items_analyzed == 36 and run.rejected_count == 1
    assert sorted(a.rule_id for a in run.alerts.all()) == ["R1", "R2", "R3", "R3", "R5", "R6", "R7"]


def test_alert_has_all_required_fields(analysed_run):
    alert = analysed_run.alerts.filter(rule_id="R2", username="ali").get()
    assert alert.code.startswith("ALR-") and alert.title and alert.description
    assert alert.severity == "High" and alert.rule_id == "R2" and alert.timestamp
    assert alert.source_ip and alert.username == "ali"
    assert len(alert.evidence) >= 5 and "line_no" in alert.evidence[0]
    assert alert.status == "New" and alert.engine_id.startswith("ALERT-")


def test_ip_based_rules_fill_ip_and_user(analysed_run):
    r4 = analysed_run.alerts.filter(rule_id="R4").first()
    assert r4.source_ip == r4.evidence[0]["source_ip"]
    assert Alert.objects.filter(run=analysed_run, rule_id="R1", source_ip="").count() == 0


def test_analysing_again_replaces_alerts_not_duplicates(alice_client, analysed_run):
    alice_client.post("/analyzer/run/%d/analyze/" % analysed_run.pk)
    assert analysed_run.alerts.count() == 19


def test_corrupt_content_that_passes_checks_fails_cleanly(alice_client, alice):
    """A .log file with no valid syslog lines analyses to zero events, with the rejected lines counted."""
    upload(alice_client, "junk.log", b"hello\nworld\n")
    run = AnalysisRun.objects.get(user=alice)
    alice_client.post("/analyzer/run/%d/analyze/" % run.pk)
    run.refresh_from_db()
    assert run.status == "analyzed" and run.items_analyzed == 0 and run.rejected_count == 2


def test_high_alerts_create_a_notification(analysed_run, alice):
    note = Notification.objects.get(user=alice)
    assert "high-priority" in note.title and note.is_read is False


# ---------- MITRE ----------
def test_mitre_labels_follow_the_rules(analysed_run):
    labels = {a.rule_id: a.mitre_id for a in analysed_run.alerts.all()}
    assert labels["R1"] == "T1110" and labels["R2"] == "T1110" and labels["R6"] == "T1078"
    assert labels["R4"] == "" and labels["R5"] == ""            # no invented mappings
    assert set(analysed_run.alerts.filter(rule_id="R3").values_list("mitre_id", flat=True)) <= {"T1136", "T1098"}
    assert analysed_run.alerts.filter(rule_id="R1").first().mitre_explanation


def test_mitre_page_lists_detected_techniques(alice_client, analysed_run):
    page = alice_client.get("/analyzer/mitre/")
    assert b"T1110" in page.content and b"Brute Force" in page.content and b"T1078" in page.content


def test_mitre_catalog_ids_are_known_format():
    from analyzer.mitre_info import CATALOG
    import re
    assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", key) for key in CATALOG)


# ---------- alert lifecycle ----------
def test_alert_status_can_be_updated(alice_client, analysed_run):
    alert = analysed_run.alerts.first()
    r = alice_client.post("/analyzer/alerts/%d/status/" % alert.pk, {"status": "Investigating", "note": "checking"})
    alert.refresh_from_db()
    assert r.status_code == 302 and alert.status == "Investigating" and alert.note == "checking"


def test_invalid_status_is_refused(alice_client, analysed_run):
    alert = analysed_run.alerts.first()
    alice_client.post("/analyzer/alerts/%d/status/" % alert.pk, {"status": "Hacked"})
    alert.refresh_from_db()
    assert alert.status == "New"


def test_alert_filters_and_search(alice_client, analysed_run):
    def count(query):
        return alice_client.get("/analyzer/alerts/?" + query).context["page"].paginator.count
    assert count("") == 19
    assert count("severity=High") == 7 and count("severity=Low") == 5
    assert count("rule=R1") == 5 and count("q=ali") >= 2
    assert count("status=Resolved") == 0 and count("source=gmail") == 0 and count("source=log") == 19
    first = analysed_run.alerts.filter(rule_id="R1").first()
    alice_client.post("/analyzer/alerts/%d/status/" % first.pk, {"status": "Resolved"})
    assert count("status=Resolved") == 1


def test_alert_detail_page_shows_evidence_and_mitre(alice_client, analysed_run):
    alert = analysed_run.alerts.filter(rule_id="R1").first()
    page = alice_client.get("/analyzer/alerts/%d/" % alert.pk)
    assert b"Evidence" in page.content and b"T1110" in page.content and alert.code.encode() in page.content


# ---------- history ----------
def test_history_lists_and_delete_removes_everything(alice_client, analysed_run, alice):
    assert analysed_run.title.encode() in alice_client.get("/analyzer/history/").content
    path = os.path.join(str(dj_settings.MEDIA_ROOT), "uploads", str(alice.pk), analysed_run.stored_name)
    assert os.path.isfile(path)
    alice_client.post("/analyzer/run/%d/delete/" % analysed_run.pk)
    assert not AnalysisRun.objects.filter(pk=analysed_run.pk).exists() and Alert.objects.count() == 0
    assert not os.path.exists(path)


# ---------- sample dataset (separate from personal data) ----------
def test_sample_page_shows_preview_and_rules(alice_client):
    page = alice_client.get("/analyzer/sample/")
    assert b"timestamp,source,event_type" in page.content and b"R7" in page.content and b"Run demo analysis" in page.content


def test_sample_demo_gives_known_result_and_saves_nothing(alice_client, alice):
    before = (Alert.objects.count(), AnalysisRun.objects.count(), Notification.objects.count())
    page = alice_client.post("/analyzer/sample/?source=csv")
    assert page.status_code == 200 and len(page.context["alerts"]) == 19 and page.context["events"] == 408
    assert (Alert.objects.count(), AnalysisRun.objects.count(), Notification.objects.count()) == before == (0, 0, 0)


def test_sample_auth_demo_runs_too(alice_client):
    page = alice_client.post("/analyzer/sample/?source=auth")
    assert len(page.context["alerts"]) == 7


def test_sample_never_appears_in_personal_pages(alice_client, bob_client, alice, analysed_run):
    alice_client.post("/analyzer/sample/?source=csv")
    assert Alert.objects.filter(user=alice).count() == 19                # only the uploaded file's alerts
    overview = alice_client.get("/").context
    assert overview["alert_total"] == 19 and overview["log_analyses"] == 1
    assert bob_client.get("/").context["alert_total"] == 0


def test_original_sample_dataset_files_are_untouched():
    data = read_bytes("data", "sample_logs.csv")
    assert data.count(b"\n") == 409 and data.startswith(b"timestamp,source,event_type,username,source_ip,message")
