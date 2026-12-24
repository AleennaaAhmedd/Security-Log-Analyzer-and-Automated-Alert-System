"""Verification links and e-mails (they are sent from the service address)."""
from django.conf import settings
from django.core import signing
from django.core.mail import send_mail
from django.urls import reverse

SALT = "accounts.verify-email"


def make_token(user):
    return signing.dumps({"id": user.pk, "email": user.email}, salt=SALT)


def read_token(token):
    """Return the payload or None (bad, tampered or expired token)."""
    try:
        return signing.loads(token, salt=SALT, max_age=settings.EMAIL_VERIFY_MAX_AGE)
    except signing.BadSignature:
        return None


def send_verification_email(request, user):
    link = request.build_absolute_uri(reverse("accounts:verify", args=[make_token(user)]))
    print("VERIFY LINK" , link)
    send_mail(
        "Verify your e-mail address",
        "Hello %s,\n\nPlease confirm your e-mail address for Security Log Analyzer:\n%s\n\n"
        "The link is valid for 3 days. If you did not register, ignore this message.\n"
        % (user.name, link),
        settings.DEFAULT_FROM_EMAIL, [user.email])
