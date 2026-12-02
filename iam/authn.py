"""Credential checks with lockout, replay protection and auditing."""

from __future__ import annotations

from functools import lru_cache

from flask import current_app
from werkzeug.security import check_password_hash, generate_password_hash

from . import audit, lifecycle
from .models import User, db, now


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    return generate_password_hash("not-a-real-password")


def password_login(username: str, password: str) -> User | None:
    """Return the user if the password is right and the account may sign in.

    Every failure looks the same to the caller and costs one password-hash
    check, so responses don't reveal which usernames exist.
    """
    user = User.find_by_username(username) if username else None
    reason = None
    if user is None:
        reason = "unknown_user"
    elif not user.active:
        reason = "disabled"
    elif user.is_locked_out():
        reason = "locked_out"
    if reason:
        check_password_hash(_dummy_hash(), password)
        audit.record("login.failed", actor="anonymous" if user is None else f"user:{user.id}",
                     user_id=user.id if user else None, reason=reason, username=username[:64])
        db.session.commit()
        return None

    if not user.check_password(password):
        _register_failure(user, "login.failed", "bad_password")
        db.session.commit()
        return None

    if lifecycle.enrollment_overdue(user):
        # The scheduled sweep would catch this too; enforce it at sign-in as well.
        lifecycle.disable_account(user, reason="mfa_enrollment_overdue", actor="system:login")
        db.session.commit()
        return None

    user.failed_attempts = 0
    user.last_login_at = now()
    audit.record("login.password_ok", actor=f"user:{user.id}", user_id=user.id)
    db.session.commit()
    return user


def verify_totp(user: User, code: str) -> bool:
    """Check a TOTP code with clock-drift tolerance, replay protection and lockout."""
    if user.is_locked_out():
        audit.record("mfa.failed", actor=f"user:{user.id}", user_id=user.id, reason="locked_out")
        db.session.commit()
        return False
    totp = user.totp()
    counter = totp.verify(code, last_counter=user.totp_last_counter) if totp else None
    if counter is None:
        _register_failure(user, "mfa.failed", "bad_or_reused_code")
        db.session.commit()
        return False
    user.totp_last_counter = counter
    user.failed_attempts = 0
    audit.record("mfa.verified", actor=f"user:{user.id}", user_id=user.id)
    db.session.commit()
    return True


def _register_failure(user: User, action: str, reason: str) -> None:
    user.failed_attempts += 1
    audit.record(action, actor=f"user:{user.id}", user_id=user.id, reason=reason,
                 attempt=user.failed_attempts)
    if user.failed_attempts >= current_app.config["MAX_FAILED_ATTEMPTS"]:
        user.failed_attempts = 0
        user.locked_until = now() + current_app.config["LOCKOUT_SECONDS"]
        audit.record("account.locked", actor="system:lockout", user_id=user.id,
                     until=user.locked_until)
