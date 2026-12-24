from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from django.views.decorators.http import require_POST

from .emails import read_token, send_verification_email
from .forms import ProfileForm, RegisterForm
from .models import User


def register(request):
    if request.user.is_authenticated:
        return redirect("dashboard:overview")
    form = RegisterForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        send_verification_email(request, user)
        return render(request, "accounts/check_email.html", {"email": user.email})
    return render(request, "accounts/register.html", {"form": form})


def verify_email(request, token):
    payload = read_token(token)
    user = User.objects.filter(pk=payload["id"], email=payload["email"]).first() if payload else None
    if user is None:
        return render(request, "accounts/verify_result.html", {"ok": False}, status=400)
    if not user.email_verified:
        user.email_verified = True
        user.save(update_fields=["email_verified"])
    return render(request, "accounts/verify_result.html", {"ok": True})


@require_POST
def resend_verification(request):
    """Always gives the same answer, so nobody can find out which e-mails are registered."""
    email = (request.POST.get("email") or "").strip().lower()
    user = User.objects.filter(email=email, email_verified=False).first()
    if user:
        send_verification_email(request, user)
    messages.info(request, "If that address is registered and not verified, a new link was sent.")
    return redirect("accounts:login")


@login_required
def settings_page(request):
    from gmailsec.models import GmailConnection
    form = ProfileForm(request.POST or None, instance=request.user)
    if request.method == "POST" and form.is_valid():
        form.save()
        messages.success(request, "Profile updated.")
        return redirect("accounts:settings")
    connection = GmailConnection.objects.filter(user=request.user).first()
    return render(request, "accounts/settings.html", {"form": form, "connection": connection})
