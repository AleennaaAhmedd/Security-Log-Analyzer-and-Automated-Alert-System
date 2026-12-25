"""PHASE 1: registration, e-mail verification, login, logout, password reset, sessions, protected pages."""
import re

import pytest
from django.core import mail, signing
from django.test import Client

from accounts import emails
from accounts.models import User
from tests_web.conftest import PASSWORD

REGISTER = {"name": "Zara", "email": "zara@example.com", "password1": PASSWORD, "password2": PASSWORD}


def link_from_outbox(pattern):
    body = mail.outbox[-1].body
    return re.search(pattern, body).group(0)


# ---------- registration ----------
def test_register_creates_unverified_user_and_sends_mail(db):
    response = Client().post("/accounts/register/", REGISTER)
    assert response.status_code == 200
    user = User.objects.get(email="zara@example.com")
    assert user.email_verified is False and user.name == "Zara"
    assert len(mail.outbox) == 1 and "/accounts/verify/" in mail.outbox[0].body


def test_password_is_hashed_not_plain(db):
    Client().post("/accounts/register/", REGISTER)
    user = User.objects.get(email="zara@example.com")
    assert user.password != PASSWORD and PASSWORD not in user.password
    assert user.check_password(PASSWORD)


def test_real_settings_use_pbkdf2_hasher():
    from django.conf import global_settings
    assert "PBKDF2" in global_settings.PASSWORD_HASHERS[0]
    import secplatform.settings as real
    assert not hasattr(real, "PASSWORD_HASHERS")        # production settings keep Django's strong default


@pytest.mark.parametrize("password", ["short1", "password1234", "12345678901234"])
def test_weak_passwords_are_rejected(db, password):
    data = dict(REGISTER, password1=password, password2=password)
    response = Client().post("/accounts/register/", data)
    assert response.status_code == 200 and not User.objects.filter(email="zara@example.com").exists()


def test_password_mismatch_rejected(db):
    response = Client().post("/accounts/register/", dict(REGISTER, password2="Different-Passw0rd!"))
    assert not User.objects.exists() and b"do not match" in response.content


def test_duplicate_email_rejected_case_insensitive(db, alice):
    response = Client().post("/accounts/register/", dict(REGISTER, email="ALICE@example.com"))
    assert User.objects.count() == 1 and b"already exists" in response.content


# ---------- e-mail verification ----------
def test_unverified_user_cannot_log_in(make_user):
    make_user("u@example.com", verified=False)
    response = Client().post("/accounts/login/", {"username": "u@example.com", "password": PASSWORD})
    assert response.status_code == 200 and b"verify your e-mail" in response.content.lower()
    assert "_auth_user_id" not in Client().session


def test_verification_link_activates_and_login_works(db):
    c = Client()
    c.post("/accounts/register/", REGISTER)
    path = link_from_outbox(r"/accounts/verify/[^\s]+")
    assert c.get(path).status_code == 200
    assert User.objects.get(email="zara@example.com").email_verified is True
    response = c.post("/accounts/login/", {"username": "zara@example.com", "password": PASSWORD})
    assert response.status_code == 302 and response.url == "/"


def test_tampered_or_expired_verification_token_fails(make_user, settings):
    user = make_user("t@example.com", verified=False)
    token = emails.make_token(user)
    assert Client().get("/accounts/verify/%sX/" % token).status_code == 400
    settings.EMAIL_VERIFY_MAX_AGE = -1
    assert Client().get("/accounts/verify/%s/" % token).status_code == 400
    user.refresh_from_db()
    assert user.email_verified is False


def test_token_of_old_email_does_not_verify_changed_email(make_user):
    user = make_user("old@example.com", verified=False)
    token = emails.make_token(user)
    user.email = "new@example.com"
    user.save()
    assert Client().get("/accounts/verify/%s/" % token).status_code == 400


def test_resend_gives_same_answer_for_unknown_email(make_user):
    make_user("known@example.com", verified=False)
    c = Client()
    r1 = c.post("/accounts/verify/resend/", {"email": "known@example.com"}, follow=True)
    n = len(mail.outbox)
    r2 = c.post("/accounts/verify/resend/", {"email": "nobody@example.com"}, follow=True)
    assert n == 1 and len(mail.outbox) == 1                 # no mail for the unknown address
    assert r1.content.count(b"a new link was sent") == r2.content.count(b"a new link was sent") == 1


# ---------- login / logout / sessions ----------
def test_login_logout_flow(alice):
    c = Client()
    assert c.post("/accounts/login/", {"username": "alice@example.com", "password": PASSWORD}).status_code == 302
    assert c.get("/").status_code == 200
    assert c.get("/accounts/logout/").status_code == 405     # logout needs POST
    assert c.post("/accounts/logout/").status_code == 302
    assert c.get("/").status_code == 302                     # logged out: redirected to login


def test_wrong_password_and_unknown_user_show_same_message(alice):
    c = Client()
    a = c.post("/accounts/login/", {"username": "alice@example.com", "password": "wrong-password-1"})
    b = c.post("/accounts/login/", {"username": "ghost@example.com", "password": "wrong-password-1"})
    assert b"Please enter a correct" in a.content and b"Please enter a correct" in b.content


def test_account_locks_after_repeated_failures(alice, settings):
    from django.core.cache import cache
    cache.clear()
    c = Client()
    for _ in range(settings.LOGIN_MAX_FAILURES):
        c.post("/accounts/login/", {"username": "alice@example.com", "password": "bad-password-1"})
    response = c.post("/accounts/login/", {"username": "alice@example.com", "password": PASSWORD})
    assert b"Too many failed attempts" in response.content and "_auth_user_id" not in c.session
    cache.clear()


def test_open_redirect_is_blocked(alice):
    response = Client().post("/accounts/login/?next=https://evil.example/", {
        "username": "alice@example.com", "password": PASSWORD, "next": "https://evil.example/"})
    assert response.status_code == 302 and "evil.example" not in response.url


def test_session_cookie_flags(alice):
    c = Client()
    c.post("/accounts/login/", {"username": "alice@example.com", "password": PASSWORD})
    cookie = c.cookies["sessionid"]
    assert cookie["httponly"] and cookie["samesite"] == "Lax"


# ---------- password reset ----------
def test_password_reset_flow(alice):
    c = Client()
    assert c.post("/accounts/password-reset/", {"email": "alice@example.com"}).status_code == 302
    assert len(mail.outbox) == 1
    path = link_from_outbox(r"/accounts/reset/[^\s]+")
    page = c.get(path, follow=True)
    set_url = page.redirect_chain[-1][0]
    new_password = "Brand-New-Passw0rd!9"
    done = c.post(set_url, {"new_password1": new_password, "new_password2": new_password})
    assert done.status_code == 302
    assert Client().post("/accounts/login/", {"username": "alice@example.com", "password": new_password}).status_code == 302
    assert not Client().post("/accounts/login/", {"username": "alice@example.com", "password": PASSWORD}).status_code == 302


def test_password_reset_unknown_email_gives_no_hint(db):
    response = Client().post("/accounts/password-reset/", {"email": "nobody@example.com"})
    assert response.status_code == 302 and len(mail.outbox) == 0


def test_reset_link_cannot_be_reused(alice):
    c = Client()
    c.post("/accounts/password-reset/", {"email": "alice@example.com"})
    path = link_from_outbox(r"/accounts/reset/[^\s]+")
    set_url = c.get(path, follow=True).redirect_chain[-1][0]
    pw = "Another-Passw0rd!77"
    c.post(set_url, {"new_password1": pw, "new_password2": pw})
    again = Client().get(path, follow=True)
    assert b"invalid or was already used" in again.content


# ---------- protected pages and settings ----------
PROTECTED = ["/", "/notifications/", "/analyzer/", "/analyzer/sample/", "/analyzer/alerts/", "/analyzer/mitre/",
             "/analyzer/history/", "/gmail/", "/reports/", "/accounts/settings/"]


@pytest.mark.parametrize("url", PROTECTED)
def test_private_pages_redirect_anonymous_users_to_login(db, url):
    response = Client().get(url)
    assert response.status_code == 302 and response.url.startswith("/accounts/login/")


@pytest.mark.parametrize("url", PROTECTED)
def test_private_pages_open_for_logged_in_user(alice_client, url):
    assert alice_client.get(url).status_code == 200


def test_profile_and_password_change(alice_client, alice):
    alice_client.post("/accounts/settings/", {"name": "Alice Updated"})
    alice.refresh_from_db()
    assert alice.name == "Alice Updated"
    new = "Changed-Passw0rd!55"
    r = alice_client.post("/accounts/password-change/", {"old_password": PASSWORD, "new_password1": new, "new_password2": new})
    assert r.status_code == 302
    alice.refresh_from_db()
    assert alice.check_password(new)


def test_admin_is_not_open_to_normal_users(alice_client):
    assert alice_client.get("/admin/").status_code == 302      # redirected to the admin login


def test_console_mail_backend_prints_link_on_one_unbroken_line(capsys):
    from django.core.mail import get_connection, EmailMessage
    link = "http://127.0.0.1:8000/accounts/verify/" + "a" * 150 + ":1xgiWr:" + "b" * 43 + "/"
    conn = get_connection("accounts.mail_backends.ReadableConsoleEmailBackend")
    EmailMessage("Subject", "Open:\n" + link + "\n", "a@b.c", ["x@y.z"], connection=conn).send()
    assert link in capsys.readouterr().out
