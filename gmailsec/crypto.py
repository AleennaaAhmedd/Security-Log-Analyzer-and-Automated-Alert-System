"""Encrypts OAuth tokens before they are stored (Fernet = AES-128-CBC + HMAC)."""
import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings


def _fernet():
    key = settings.TOKEN_ENCRYPTION_KEY
    if not key:        # derive a key from SECRET_KEY when no separate key is set
        key = base64.urlsafe_b64encode(hashlib.sha256(settings.SECRET_KEY.encode()).digest()).decode()
    return Fernet(key.encode() if isinstance(key, str) else key)


def encrypt(text):
    return _fernet().encrypt(text.encode("utf-8")).decode("ascii") if text else ""


def decrypt(token):
    if not token:
        return ""
    try:
        return _fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except InvalidToken:
        return ""
