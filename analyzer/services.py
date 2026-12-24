"""Saving analysis results for ONE user. The sample dataset never goes through here."""
import logging

from django.db import transaction
from django.utils import timezone

from dashboard.notifications import notify_user

from . import engine
from .models import Alert, AnalysisRun
from .validators import private_path

log = logging.getLogger(__name__)


def analyze_run(run):
    """Run the engine on the user's stored file and save alerts for that user only."""
    try:
        result = engine.run_engine(private_path(run), run.log_format, run.year)
    except (OSError, ValueError) as error:
        log.warning("analysis failed for run %s: %s", run.pk, error)
        run.status, run.error = "failed", str(error)[:300]
        run.save(update_fields=["status", "error"])
        return run

    with transaction.atomic():
        run.alerts.all().delete()                      # analysing again replaces the old result
        Alert.objects.bulk_create([Alert(user=run.user, run=run, **fields) for fields in result["alerts"]])
        run.status = "analyzed"
        run.analyzed_at = timezone.now()
        run.items_analyzed = len(result["events"])
        run.rejected_count = len(result["rejected"])
        run.error = ""
        run.save()

    counts = run.severity_counts()
    important = counts["Critical"] + counts["High"]
    if important:
        notify_user(run.user, "%d high-priority alert(s) in %s" % (important, run.title),
                    "Critical: %d, High: %d. Open the Security Alerts page to review them."
                    % (counts["Critical"], counts["High"]),
                    level="High", link="/analyzer/run/%d/" % run.pk)
    return run
