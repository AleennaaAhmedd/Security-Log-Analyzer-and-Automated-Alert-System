"""Settings of the Security Log Analyzer platform (Version 3.0).
All secrets come from environment variables or a local .env file (never from the code)."""

import os
import sys
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent

# The detection engine of Version 1/2 lives in src/. It is imported, not copied.
sys.path.insert(0, str(BASE_DIR / "src"))


def load_env_file(path):
    """Tiny .env reader: KEY=VALUE per line. Real environment variables win."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


# Tests set DJANGO_SKIP_DOTENV=1 to prove the settings refuse to start without a secret key.
if not os.environ.get("DJANGO_SKIP_DOTENV"):
    load_env_file(BASE_DIR / ".env")


def env(name, default=None):
    return os.environ.get(name, default)


def env_bool(name, default=False):
    return str(env(name, str(default))).lower() in ("1", "true", "yes", "on")


DEBUG = env_bool("DJANGO_DEBUG", False)

SECRET_KEY = env("DJANGO_SECRET_KEY")
if not SECRET_KEY:
    if DEBUG:
        SECRET_KEY = "dev-only-insecure-key-change-me"
    else:
        raise ImproperlyConfigured("Set DJANGO_SECRET_KEY (see .env.example).")

ALLOWED_HOSTS = [h.strip() for h in env("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()]
CSRF_TRUSTED_ORIGINS = [o.strip() for o in env("DJANGO_CSRF_TRUSTED_ORIGINS", "").split(",") if o.strip()]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "accounts",
    "analyzer",
    "gmailsec",
    "reports",
    "dashboard",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "secplatform.middleware.SecurityHeadersMiddleware",
]

ROOT_URLCONF = "secplatform.urls"
WSGI_APPLICATION = "secplatform.wsgi.application"

TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [BASE_DIR / "templates"],
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.request",
        "django.contrib.auth.context_processors.auth",
        "django.contrib.messages.context_processors.messages",
        "dashboard.context_processors.notifications",
    ]},
}]

# ---- database: SQLite by default; PostgreSQL if DB_ENGINE=postgres ----
if env("DB_ENGINE", "sqlite") == "postgres":
    DATABASES = {"default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": env("DB_NAME", "securitylog"), "USER": env("DB_USER", "postgres"),
        "PASSWORD": env("DB_PASSWORD", ""), "HOST": env("DB_HOST", "localhost"),
        "PORT": env("DB_PORT", "5432"),
    }}
else:
    DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3",
                             "NAME": BASE_DIR / env("SQLITE_NAME", "platform.sqlite3")}}

# ---- users and passwords ----
AUTH_USER_MODEL = "accounts.User"
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 10}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]
# Django's default hasher is PBKDF2-SHA256 with a random salt per password.
LOGIN_URL = "accounts:login"
LOGIN_REDIRECT_URL = "dashboard:overview"
LOGOUT_REDIRECT_URL = "accounts:login"
LOGIN_MAX_FAILURES = int(env("LOGIN_MAX_FAILURES", "5"))
LOGIN_LOCK_SECONDS = int(env("LOGIN_LOCK_SECONDS", "300"))
EMAIL_VERIFY_MAX_AGE = 3 * 24 * 3600          # verification links live 3 days

# ---- sessions and cookies ----
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_AGE = 24 * 3600
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = not DEBUG
SECURE_SSL_REDIRECT = env_bool("DJANGO_SSL_REDIRECT", False)
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"

# ---- e-mail (verification, password reset, notifications) ----
# Default: print e-mails in the terminal. For real e-mail set EMAIL_BACKEND=smtp and the EMAIL_* values.
if env("EMAIL_BACKEND", "console") == "smtp":
    EMAIL_BACKEND = "django.core.mail.backends.smtp.EmailBackend"
    EMAIL_HOST = env("EMAIL_HOST", "")
    EMAIL_PORT = int(env("EMAIL_PORT", "587"))
    EMAIL_HOST_USER = env("EMAIL_HOST_USER", "")
    EMAIL_HOST_PASSWORD = env("EMAIL_HOST_PASSWORD", "")
    EMAIL_USE_TLS = env_bool("EMAIL_USE_TLS", True)
else:
    EMAIL_BACKEND = "accounts.mail_backends.ReadableConsoleEmailBackend"
DEFAULT_FROM_EMAIL = env("DEFAULT_FROM_EMAIL", "Security Log Analyzer <no-reply@localhost>")
NOTIFY_BY_EMAIL = env_bool("NOTIFY_BY_EMAIL", False)   # sends from the service address, never from a user's Gmail

# ---- uploads ----
MEDIA_ROOT = BASE_DIR / env("UPLOAD_DIR", "user_uploads")
MAX_UPLOAD_BYTES = int(env("MAX_UPLOAD_BYTES", str(5 * 1024 * 1024)))
DATA_UPLOAD_MAX_MEMORY_SIZE = MAX_UPLOAD_BYTES + 1024 * 1024
FILE_UPLOAD_MAX_MEMORY_SIZE = MAX_UPLOAD_BYTES
ALLOWED_UPLOAD_EXTENSIONS = (".csv", ".log", ".txt")

# ---- detection engine and sample data (Version 1/2 files) ----
RULES_CONFIG_PATH = BASE_DIR / "config" / "rules_config.json"
SAMPLE_CSV_PATH = BASE_DIR / "data" / "sample_logs.csv"
SAMPLE_AUTH_PATH = BASE_DIR / "data" / "sample_auth.log"
SAMPLE_AUTH_YEAR = 2026

# ---- Gmail / Google OAuth (read-only) ----
GOOGLE_CLIENT_ID = env("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = env("GOOGLE_CLIENT_SECRET", "")
GOOGLE_REDIRECT_URI = env("GOOGLE_REDIRECT_URI", "http://localhost:8000/gmail/callback/")
GOOGLE_SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]
# Key used to encrypt stored tokens. If empty, a key is derived from SECRET_KEY.
TOKEN_ENCRYPTION_KEY = env("TOKEN_ENCRYPTION_KEY", "")
GMAIL_MAX_MESSAGES = int(env("GMAIL_MAX_MESSAGES", "50"))

# ---- misc ----
LANGUAGE_CODE = "en-us"
TIME_ZONE = env("TIME_ZONE", "Asia/Karachi")
USE_TZ = True
STATIC_URL = "static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LOGGING = {
    "version": 1, "disable_existing_loggers": False,
    "formatters": {"plain": {"format": "%(asctime)s %(levelname)s %(name)s: %(message)s"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "plain"}},
    "root": {"handlers": ["console"], "level": "INFO"},
}
