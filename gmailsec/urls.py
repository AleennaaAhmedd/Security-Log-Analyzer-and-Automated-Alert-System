from django.urls import path

from . import views

app_name = "gmailsec"
urlpatterns = [
    path("", views.home, name="home"),
    path("connect/", views.connect, name="connect"),
    path("callback/", views.callback, name="callback"),
    path("disconnect/", views.disconnect, name="disconnect"),
    path("analyze/", views.analyze, name="analyze"),
    path("result/<int:pk>/", views.result_detail, name="result"),
]
