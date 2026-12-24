from django.contrib.auth.decorators import login_required
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, render
from django.views.decorators.http import require_GET

from analyzer.models import AnalysisRun
from analyzer.engine import run_sample
from . import builders


@login_required
@require_GET
def report_list(request):
    runs = AnalysisRun.objects.filter(user=request.user, status="analyzed")
    return render(request, "reports/list.html", {"runs": runs})


def _response(data, fmt, name):
    if fmt not in builders.FORMATS:
        raise Http404("Unknown format")
    writer, content_type, ext = builders.FORMATS[fmt]
    response = HttpResponse(writer(data), content_type=content_type)
    response["Content-Disposition"] = 'attachment; filename="%s.%s"' % (name, ext)
    return response


@login_required
@require_GET
def run_report(request, pk, fmt):
    run = get_object_or_404(AnalysisRun, pk=pk, user=request.user)      # ownership check on the server
    if run.status != "analyzed":
        raise Http404("Analyse the file first")
    return _response(builders.from_run(run), fmt, "report-%s-%d" % (run.kind, run.pk))


@login_required
@require_GET
def sample_report(request, source, fmt):
    label, result = run_sample(source)          # built in memory, nothing is saved
    return _response(builders.from_sample(label, result), fmt, "sample-report-" + source)
