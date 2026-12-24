"""Checks for uploaded log files. The file is never executed, only read as text."""
import csv
import io
import os
import re
import uuid

from django.conf import settings

CSV_REQUIRED = {"timestamp", "event_type"}


class UploadError(ValueError):
    """The message is safe to show to the user."""


def clean_display_name(name):
    name = os.path.basename(str(name or "")).replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip()
    return (name or "upload")[:100]


def detect_format(filename, requested):
    ext = os.path.splitext(filename.lower())[1]
    if ext not in settings.ALLOWED_UPLOAD_EXTENSIONS:
        raise UploadError("File type not allowed. Upload a .csv, .log or .txt file.")
    if requested in ("csv", "auth"):
        wanted = requested
    else:
        wanted = "csv" if ext == ".csv" else "auth"
    if wanted == "csv" and ext != ".csv":
        raise UploadError("A CSV log must have the .csv extension.")
    if wanted == "auth" and ext == ".csv":
        raise UploadError("An auth.log file must end with .log or .txt, not .csv.")
    return wanted


def validate_upload(uploaded, requested_format="auto"):
    """Return (format, raw_bytes). Raise UploadError with a clear message when the file is not valid."""
    name = clean_display_name(uploaded.name)
    log_format = detect_format(name, requested_format)
    if uploaded.size == 0:
        raise UploadError("The file is empty.")
    if uploaded.size > settings.MAX_UPLOAD_BYTES:
        raise UploadError("The file is too large (limit %d MB)." % (settings.MAX_UPLOAD_BYTES // (1024 * 1024)))
    raw = uploaded.read(settings.MAX_UPLOAD_BYTES + 1)
    if len(raw) > settings.MAX_UPLOAD_BYTES:
        raise UploadError("The file is too large.")
    if b"\x00" in raw:
        raise UploadError("The file looks binary or corrupted. Only text logs are accepted.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise UploadError("The file is not valid UTF-8 text.")
    if not text.strip():
        raise UploadError("The file has no content.")

    if log_format == "csv":
        try:
            reader = csv.DictReader(io.StringIO(text))
            header = set(reader.fieldnames or [])        # exact names, the parser uses them too
            first_row = next(reader, None)
        except csv.Error:
            raise UploadError("The CSV file is damaged and cannot be read.")
        missing = CSV_REQUIRED - header
        if missing:
            raise UploadError("Missing required column(s): " + ", ".join(sorted(missing)))
        if first_row is None:
            raise UploadError("The CSV file has a header but no data rows.")
    return log_format, raw


def save_private_file(user, log_format, raw):
    """Write the bytes under a random name in the user's own folder. Return the stored name."""
    ext = ".csv" if log_format == "csv" else ".log"
    stored = uuid.uuid4().hex + ext
    folder = os.path.join(str(settings.MEDIA_ROOT), "uploads", str(user.pk))
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, stored), "wb") as f:
        f.write(raw)
    return stored


def private_path(run):
    return os.path.join(str(settings.MEDIA_ROOT), "uploads", str(run.user_id), run.stored_name)
