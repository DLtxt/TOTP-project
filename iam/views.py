"""Browser pages: sign-in, TOTP check, TOTP enrollment, and OAuth /authorize."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from urllib.parse import urlencode

import qrcode
import qrcode.image.svg
from authlib.oauth2 import OAuth2Error
from flask import Blueprint, current_app, redirect, render_template, request, session, url_for
from markupsafe import Markup

from . import authn, lifecycle
from .models import db
from .oauth import authorization_server
from .security import check_csrf, safe_next
from .sessions import current_user, record_mfa, start_session

bp = Blueprint("auth", __name__)

BAD_LOGIN = "Sign-in failed. Check your username and password, or try again later."
BAD_CODE = "That code didn't work. Wait for the next code and try again."


@bp.get("/")
def home():
    return render_template("home.html", user=current_user())


@bp.get("/authorize")
def authorize():
    server = authorization_server()
    user = current_user()
    try:
        grant = server.get_consent_grant(end_user=user)
    except OAuth2Error as error:
        if error.redirect_uri:  # the client is known: send the error back to it
            return server.handle_error_response(None, error)
        return render_template("error.html", error=error), error.status_code or 400

    if request.args.get("prompt") == "login":
        session.clear()  # the client wants a fresh password sign-in
        return redirect(url_for("auth.login", next=_this_url_without("prompt")))
    if user is None:
        return redirect(url_for("auth.login", next=request.full_path))
    if not user.mfa_enrolled:
        return redirect(url_for("auth.enroll", next=request.full_path))
    if _needs_step_up():
        return redirect(url_for("auth.mfa", next=request.full_path))
    # First-party clients only, so there is no separate consent screen.
    return server.create_authorization_response(grant_user=user, grant=grant)


def _needs_step_up() -> bool:
    """The client's acr_values/max_age (sent after an RFC 9470 challenge) say
    the current session isn't strong or recent enough."""
    if "mfa" in request.args.get("acr_values", "").split() and session.get("acr") != "mfa":
        return True
    max_age = request.args.get("max_age", type=int)
    return max_age is not None and time.time() - session.get("auth_time", 0) > max_age


def _this_url_without(name: str) -> str:
    params = [(key, value) for key, value in request.args.items(multi=True) if key != name]
    return f"{request.path}?{urlencode(params)}"


@bp.route("/login", methods=["GET", "POST"])
def login():
    next_url = safe_next(request.values.get("next"))
    if request.method == "POST":
        check_csrf()
        user = authn.password_login(request.form.get("username", "").strip(),
                                    request.form.get("password", ""))
        if user is not None:
            start_session(user)
            if not user.mfa_enrolled:
                return redirect(url_for("auth.enroll", next=next_url))
            return redirect(next_url)
        return render_template("login.html", next=next_url, error=BAD_LOGIN), 401
    return render_template("login.html", next=next_url)


@bp.route("/mfa", methods=["GET", "POST"])
def mfa():
    next_url = safe_next(request.values.get("next"))
    user = current_user()
    if user is None:
        return redirect(url_for("auth.login", next=next_url))
    if not user.mfa_enrolled:
        return redirect(url_for("auth.enroll", next=next_url))
    if request.method == "POST":
        check_csrf()
        if authn.verify_totp(user, request.form.get("code", "")):
            record_mfa()
            return redirect(next_url)
        return render_template("mfa.html", next=next_url, error=BAD_CODE), 401
    return render_template("mfa.html", next=next_url)


@bp.route("/enroll", methods=["GET", "POST"])
def enroll():
    next_url = safe_next(request.values.get("next"))
    user = current_user()
    if user is None:
        return redirect(url_for("auth.login", next=next_url))
    if user.mfa_enrolled:
        return redirect(next_url)
    if user.totp_secret_encrypted is None:
        lifecycle.issue_totp_secret(user)
        db.session.commit()
    error, status = None, 200
    if request.method == "POST":
        check_csrf()
        if authn.verify_totp(user, request.form.get("code", "")):
            lifecycle.complete_enrollment(user, actor=f"user:{user.id}")
            db.session.commit()
            record_mfa()  # confirming the code proves the user has the authenticator
            return redirect(next_url)
        error, status = BAD_CODE, 401
    secret = user.totp_secret()
    uri = user.totp().provisioning_uri(user.username, current_app.config["TOTP_ISSUER"])
    return render_template(
        "enroll.html",
        qr=Markup(_qr_svg(uri)),  # generated SVG markup, not user input
        secret=" ".join(secret[i:i + 4] for i in range(0, len(secret), 4)),
        deadline=_format_time(user.enroll_by),
        next=next_url,
        error=error,
    ), status


@bp.post("/logout")
def logout():
    check_csrf()
    session.clear()
    return redirect(url_for("auth.home"))


def _qr_svg(data: str) -> str:
    image = qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage, box_size=8)
    return image.to_string(encoding="unicode")


def _format_time(timestamp: int | None) -> str | None:
    if not timestamp:
        return None
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
