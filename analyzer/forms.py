from django import forms

from .models import SEVERITIES, STATUSES


class UploadForm(forms.Form):
    file = forms.FileField()
    log_format = forms.ChoiceField(choices=[("auto", "Detect from file name"), ("csv", "CSV log"),
                                            ("auth", "Linux auth.log")], required=False)
    year = forms.IntegerField(required=False, min_value=1970, max_value=2100,
                              help_text="Year of the log (auth.log lines have no year).")


class AlertFilterForm(forms.Form):
    q = forms.CharField(required=False, max_length=100)
    severity = forms.ChoiceField(required=False, choices=[("", "All")] + [(s, s) for s in SEVERITIES])
    status = forms.ChoiceField(required=False, choices=[("", "All")] + [(s, s) for s in STATUSES])
    rule = forms.CharField(required=False, max_length=10)
    source = forms.ChoiceField(required=False, choices=[("", "All"), ("log", "Logs"), ("gmail", "Gmail")])


class StatusForm(forms.Form):
    status = forms.ChoiceField(choices=[(s, s) for s in STATUSES])
    note = forms.CharField(required=False, widget=forms.Textarea, max_length=2000)
