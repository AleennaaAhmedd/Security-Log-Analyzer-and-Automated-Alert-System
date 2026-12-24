from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path("admin/", admin.site.urls),
    path("accounts/", include("accounts.urls")),
    path("analyzer/", include("analyzer.urls")),
    path("gmail/", include("gmailsec.urls")),
    path("reports/", include("reports.urls")),
    path("", include("dashboard.urls")),
]
