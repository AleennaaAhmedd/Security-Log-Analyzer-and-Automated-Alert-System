"""Google OAuth 2.0 (authorization-code flow with PKCE). The user logs in on Google's own page.
This application never sees or stores the Gmail password."""
import hmac
import logging

import requests
from django.conf import settings

log = logging.getLogger(__name__)
REVOKE_URL = "https://oauth2.googleapis.com/revoke"


def is_configured():
    return bool(settings.GOOGLE_CLIENT_ID and settings.GOOGLE_CLIENT_SECRET)


def build_flow(state=None):
    from google_auth_oauthlib.flow import Flow
    config = {"web": {
        "client_id": settings.GOOGLE_CLIENT_ID, "client_secret": settings.GOOGLE_CLIENT_SECRET,
        "auth_uri": "https://accounts.google.com/o/oauth2/auth", "token_uri": "https://oauth2.googleapis.com/token",
        "redirect_uris": [settings.GOOGLE_REDIRECT_URI]}}
    return Flow.from_client_config(config, scopes=settings.GOOGLE_SCOPES, state=state,
                                   redirect_uri=settings.GOOGLE_REDIRECT_URI)


def start_authorization(session):
    """Return the Google URL. State and PKCE verifier are kept in the user's session."""
    flow = build_flow()
    url, state = flow.authorization_url(access_type="offline", prompt="consent")
    session["gmail_oauth_state"] = state
    session["gmail_oauth_verifier"] = flow.code_verifier
    return url


def state_is_valid(session, received_state):
    expected = session.pop("gmail_oauth_state", None)
    return bool(expected and received_state and hmac.compare_digest(expected, received_state))


def exchange_code(session, state, code):
    """Swap the one-time code for tokens. Return the Credentials object."""
    flow = build_flow(state=state)
    flow.code_verifier = session.pop("gmail_oauth_verifier", None)
    flow.fetch_token(code=code)
    return flow.credentials


def revoke_token(token):
    """Tell Google to cancel the token. Return True on success. Never raises."""
    if not token:
        return False
    try:
        response = requests.post(REVOKE_URL, params={"token": token}, timeout=10,
                                 headers={"content-type": "application/x-www-form-urlencoded"})
        return response.status_code == 200
    except requests.RequestException as error:
        log.warning("token revoke failed: %s", error)
        return False
