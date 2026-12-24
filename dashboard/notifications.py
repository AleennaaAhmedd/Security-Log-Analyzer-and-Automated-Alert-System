"""In-app notifications (always) and optional e-mail from the SERVICE address.
Nothing is ever sent from a user's Gmail account."""
import logging

from django.conf import settings
from django.core.mail import send_mail

from .models import Notification

log = logging.getLogger(__name__)


def notify_user(user, title, message="", level="Info", link=""):
    note = Notification.objects.create(user=user, title=title[:200], message=message, level=level, link=link)
    if settings.NOTIFY_BY_EMAIL and level in ("High", "Critical"):
        try:
            send_mail("[Security Log Analyzer] " + title, message or title,
                      settings.DEFAULT_FROM_EMAIL, [user.email], fail_silently=False)
        except Exception as error:               # a mail problem must not break the analysis
            log.warning("notification e-mail failed: %s", error)
    return note
