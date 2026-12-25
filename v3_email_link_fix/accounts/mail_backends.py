"""Development e-mail backend that prints the e-mail as plain text.

Django's normal console backend prints e-mails in 'quoted-printable' form: long lines are cut
after 76 characters and an '=' is added at the cut. A long verification link then breaks in the
terminal and cannot be copied correctly. This backend prints the readable text instead."""
import sys

from django.core.mail.backends.base import BaseEmailBackend


class ReadableConsoleEmailBackend(BaseEmailBackend):
    def send_messages(self, email_messages):
        out = self.stream = getattr(self, "stream", None) or sys.stdout
        count = 0
        for message in email_messages:
            out.write("\n" + "=" * 70 + "\n")
            out.write("To: %s\nSubject: %s\n\n%s\n" % (", ".join(message.to), message.subject, message.body))
            out.write("=" * 70 + "\n")
            out.flush()
            count += 1
        return count
