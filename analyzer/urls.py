from django.urls import path

from . import views

app_name = "analyzer"
urlpatterns = [
    path("", views.log_home, name="home"),
    path("run/<int:pk>/", views.run_detail, name="run_detail"),
    path("run/<int:pk>/analyze/", views.run_analyze, name="run_analyze"),
    path("run/<int:pk>/delete/", views.run_delete, name="run_delete"),
    path("sample/", views.sample_home, name="sample"),
    path("alerts/", views.alert_list, name="alerts"),
    path("alerts/<int:pk>/", views.alert_detail, name="alert_detail"),
    path("alerts/<int:pk>/status/", views.alert_status, name="alert_status"),
    path("mitre/", views.mitre_page, name="mitre"),
    path("history/", views.history, name="history"),
]
