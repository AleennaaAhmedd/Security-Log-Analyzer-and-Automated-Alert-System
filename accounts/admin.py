from django.contrib import admin

from .models import User


@admin.register(User)
class UserAdmin(admin.ModelAdmin):
    list_display = ("email", "name", "email_verified", "is_staff", "date_joined")
    search_fields = ("email", "name")
    exclude = ("password",)          # never show the hash in the admin form
    readonly_fields = ("last_login", "date_joined")
