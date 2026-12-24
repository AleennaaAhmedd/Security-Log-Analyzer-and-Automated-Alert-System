"""Shared fixtures for the platform tests."""
import os
from types import SimpleNamespace

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client

ROOT = os.path.join(os.path.dirname(__file__), "..")
PASSWORD = "Str0ng-Passw0rd!x"


def read_bytes(*parts):
    with open(os.path.join(ROOT, *parts), "rb") as f:
        return f.read()


@pytest.fixture
def make_user(db):
    from accounts.models import User

    def _make(email, verified=True, name="Test User", password=PASSWORD):
        return User.objects.create_user(email, password, name=name, email_verified=verified)
    return _make


@pytest.fixture
def alice(make_user):
    return make_user("alice@example.com", name="Alice")


@pytest.fixture
def bob(make_user):
    return make_user("bob@example.com", name="Bob")


@pytest.fixture
def alice_client(alice):
    c = Client()
    c.force_login(alice)
    return c


@pytest.fixture
def bob_client(bob):
    c = Client()
    c.force_login(bob)
    return c


@pytest.fixture
def csv_upload():
    return lambda name="sample_logs.csv": SimpleUploadedFile(name, read_bytes("data", "sample_logs.csv"), "text/csv")


@pytest.fixture
def auth_upload():
    return lambda name="auth.log": SimpleUploadedFile(name, read_bytes("data", "sample_auth.log"), "text/plain")


@pytest.fixture
def analysed_run(alice_client, alice, csv_upload):
    """Alice uploads and analyses the 408-event CSV. Returns the AnalysisRun."""
    from analyzer.models import AnalysisRun
    alice_client.post("/analyzer/", {"file": csv_upload(), "log_format": "auto"})
    run = AnalysisRun.objects.get(user=alice)
    alice_client.post("/analyzer/run/%d/analyze/" % run.pk)
    run.refresh_from_db()
    return run


# ---------------- Gmail helpers ----------------
def make_message(mid="m1", subject="Hello", sender="Sam <sam@example.org>", text="See you at lunch.", html="",
                 reply_to="", return_path="", auth="", attachments=None, spf_header=""):
    from datetime import datetime, timezone
    return {"id": mid, "subject": subject, "from": sender, "reply_to": reply_to, "return_path": return_path,
            "authentication_results": auth, "received_spf": spf_header, "received_count": 3,
            "received_at": datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc), "text": text, "html": html,
            "attachments": attachments or []}


class FakeClient:
    """Replaces the real Gmail API in tests."""
    def __init__(self, messages):
        self.messages = {m["id"]: m for m in messages}
        self.calls = []

    def list_message_ids(self, max_results, query=""):
        self.calls.append(("list", max_results))
        return list(self.messages)[:max_results]

    def get_message(self, message_id):
        self.calls.append(("get", message_id))
        return self.messages[message_id]


@pytest.fixture
def messages_factory():
    return make_message


@pytest.fixture
def fake_client():
    return FakeClient


@pytest.fixture
def connected(alice):
    from gmailsec.crypto import encrypt
    from gmailsec.models import GmailConnection
    return GmailConnection.objects.create(user=alice, google_email="alice.real@gmail.com",
                                          refresh_token_enc=encrypt("refresh-secret"),
                                          access_token_enc=encrypt("access-secret"))
