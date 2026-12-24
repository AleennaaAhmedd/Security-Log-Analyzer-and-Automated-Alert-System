from django.urls import path

from . import views

app_name = "reports"
urlpatterns = [
    path("", views.report_list, name="list"),
    path("run/<int:pk>/<str:fmt>/", views.run_report, name="run"),
    path("sample/<str:source>/<str:fmt>/", views.sample_report, name="sample"),
]
