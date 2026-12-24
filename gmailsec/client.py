"""Gmail API access. READ-ONLY: only list and get calls exist in this file.
The application never sends, deletes, modifies or labels e-mails, and never downloads attachments."""
import base64
import logging
from datetime import datetime, timezone as dt_timezone

from django.conf import settings
from django.utils import timezone

from .crypto import decrypt, encrypt

log = logging.getLogger(__name__)
TOKEN_URI = "https://oauth2.googleapis.com/token"
MAX_BODY = 200_000


class ReconnectNeeded(Exception):
    """The stored token is expired or the user revoked access. The user must connect Gmail again."""


def build_credentials(connection):
    """Credentials from the encrypted tokens of this connection. Refreshes the access token if needed."""
    from google.auth.exceptions import RefreshError
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials

    expiry = connection.token_expiry
    creds = Credentials(
        token=decrypt(connection.access_token_enc) or None,
        refresh_token=decrypt(connection.refresh_token_enc) or None,
        token_uri=TOKEN_URI, client_id=settings.GOOGLE_CLIENT_ID, client_secret=settings.GOOGLE_CLIENT_SECRET,
        scopes=settings.GOOGLE_SCOPES,
        expiry=expiry.astimezone(dt_timezone.utc).replace(tzinfo=None) if expiry else None)
    if not creds.refresh_token:
        mark_reconnect(connection)
        raise ReconnectNeeded("No refresh token stored.")
    if not creds.valid or expiry is None:          # unknown expiry: refresh to be safe
        try:
            creds.refresh(Request())
        except RefreshError as error:
            log.warning("Gmail token refresh failed for user %s: %s", connection.user_id, error)
            mark_reconnect(connection)
            raise ReconnectNeeded("Google no longer accepts the stored authorization.")
        connection.access_token_enc = encrypt(creds.token)
        connection.token_expiry = timezone.make_aware(creds.expiry, dt_timezone.utc) if creds.expiry else None
        connection.save(update_fields=["access_token_enc", "token_expiry"])
    return creds


def mark_reconnect(connection):
    connection.needs_reconnect = True
    connection.save(update_fields=["needs_reconnect"])


def header_map(headers):
    """{"from": "...", "received": ["...", ...]} with lower-case names."""
    result = {}
    for item in headers or []:
        name = item.get("name", "").lower()
        result.setdefault(name, []).append(item.get("value", ""))
    return result


def decode_body(data):
    if not data:
        return ""
    try:
        return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4)).decode("utf-8", errors="replace")[:MAX_BODY]
    except (ValueError, TypeError):
        return ""


def walk_parts(part, out):
    mime = part.get("mimeType", "")
    filename = part.get("filename") or ""
    body = part.get("body", {})
    if filename:
        out["attachments"].append({"filename": filename, "mime": mime, "size": body.get("size", 0)})
    elif mime == "text/plain":
        out["text"] += decode_body(body.get("data"))
    elif mime == "text/html":
        out["html"] += decode_body(body.get("data"))
    for child in part.get("parts", []) or []:
        walk_parts(child, out)


def parse_api_message(resource):
    """Convert a Gmail API message (format=full) into the dict used by the detector.
    Attachments are only listed (name, type, size). Their content is never downloaded."""
    payload = resource.get("payload", {})
    headers = header_map(payload.get("headers"))
    first = lambda name: (headers.get(name) or [""])[0]
    out = {"text": "", "html": "", "attachments": []}
    walk_parts(payload, out)
    received = None
    if resource.get("internalDate"):
        received = datetime.fromtimestamp(int(resource["internalDate"]) / 1000, tz=dt_timezone.utc)
    return {
        "id": resource.get("id", ""), "subject": first("subject"), "from": first("from"),
        "reply_to": first("reply-to"), "return_path": first("return-path"),
        "authentication_results": first("authentication-results"), "received_spf": first("received-spf"),
        "received_count": len(headers.get("received", [])), "received_at": received,
        "text": out["text"], "html": out["html"], "attachments": out["attachments"],
    }


class GmailClient:
    """Thin wrapper around the official Gmail API (read-only)."""
    def __init__(self, credentials):
        from googleapiclient.discovery import build
        self.service = build("gmail", "v1", credentials=credentials, cache_discovery=False)

    def profile_email(self):
        return self.service.users().getProfile(userId="me").execute()["emailAddress"]

    def list_message_ids(self, max_results, query="in:inbox newer_than:30d"):
        response = self.service.users().messages().list(userId="me", maxResults=max_results, q=query).execute()
        return [m["id"] for m in response.get("messages", [])]

    def get_message(self, message_id):
        resource = self.service.users().messages().get(userId="me", id=message_id, format="full").execute()
        return parse_api_message(resource)


def client_for(connection):
    return GmailClient(build_credentials(connection))
