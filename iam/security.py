"""Small security helpers: encryption at rest, CSRF tokens and safe redirects."""

from __future__ import annotations

import hmac
import secrets

from cryptography.fernet import Fernet
from flask import abort, current_app, request, session, url_for


def _fernet() -> Fernet:
    return Fernet(current_app.config["TOTP_ENCRYPTION_KEY"])


def encrypt(plaintext: str) -> str:
    return _fernet().encrypt(plaintext.encode()).decode()


def decrypt(ciphertext: str) -> str:
    return _fernet().decrypt(ciphertext.encode()).decode()


def csrf_token() -> str:
    """Return this session's CSRF token, creating it on first use."""
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf() -> None:
    expected = session.get("csrf", "")
    sent = request.form.get("csrf_token", "")
    if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
        abort(400, "Invalid or missing CSRF token.")


def safe_next(target: str | None) -> str:
    """Allow redirects only to paths on this site, never to another host."""
    if (
        target
        and target.startswith("/")
        and not target.startswith("//")
        and "\\" not in target
        and all(ch >= " " for ch in target)
    ):
        return target
    return url_for("auth.home")
