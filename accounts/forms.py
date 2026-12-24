from django import forms
from django.conf import settings
from django.contrib.auth import authenticate, password_validation
from django.contrib.auth.forms import AuthenticationForm
from django.core.cache import cache

from .models import User


class RegisterForm(forms.Form):
    name = forms.CharField(max_length=120)
    email = forms.EmailField()
    password1 = forms.CharField(label="Password", widget=forms.PasswordInput, strip=False)
    password2 = forms.CharField(label="Confirm password", widget=forms.PasswordInput, strip=False)

    def clean_email(self):
        email = self.cleaned_data["email"].lower()
        if User.objects.filter(email=email).exists():
            raise forms.ValidationError("An account with this e-mail already exists.")
        return email

    def clean(self):
        data = super().clean()
        if data.get("password1") and data["password1"] != data.get("password2"):
            self.add_error("password2", "The two passwords do not match.")
        elif data.get("password1"):
            candidate = User(email=data.get("email", ""), name=data.get("name", ""))
            try:
                password_validation.validate_password(data["password1"], candidate)
            except forms.ValidationError as error:
                self.add_error("password1", error)
        return data

    def save(self):
        return User.objects.create_user(self.cleaned_data["email"], self.cleaned_data["password1"],
                                        name=self.cleaned_data["name"])


class LoginForm(AuthenticationForm):
    """E-mail + password. Blocks unverified e-mails and locks an account after repeated failures."""
    username = forms.EmailField(label="E-mail", widget=forms.EmailInput(attrs={"autofocus": True}))

    def _key(self, email):
        return "login-fail:" + email.lower()

    def clean(self):
        email = (self.cleaned_data.get("username") or "").lower()
        password = self.cleaned_data.get("password")
        if email and password:
            key = self._key(email)
            if cache.get(key, 0) >= settings.LOGIN_MAX_FAILURES:
                raise forms.ValidationError(
                    "Too many failed attempts. Please wait a few minutes and try again.", code="locked")
            self.user_cache = authenticate(self.request, username=email, password=password)
            if self.user_cache is None:
                cache.set(key, cache.get(key, 0) + 1, settings.LOGIN_LOCK_SECONDS)
                raise self.get_invalid_login_error()      # same message for wrong e-mail or password
            cache.delete(key)
            self.confirm_login_allowed(self.user_cache)
        return self.cleaned_data

    def confirm_login_allowed(self, user):
        super().confirm_login_allowed(user)
        if not user.email_verified:
            raise forms.ValidationError("Please verify your e-mail address first. "
                                        "Use 'Resend verification e-mail' below.", code="unverified")


class ProfileForm(forms.ModelForm):
    class Meta:
        model = User
        fields = ["name"]
