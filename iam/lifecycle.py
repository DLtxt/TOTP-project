"""Identity lifecycle automation.

* Provisioning gives every new account a TOTP secret and an enrollment
  deadline; the account can't get tokens until the user confirms a code.
* The scheduled sweep (`flask --app iam sweep`) disables accounts that miss
  the deadline or go dormant.
* Disabling an account (offboarding, SCIM deactivation, the sweep) revokes
  everything at once: TOTP secret, browser sessions, tokens and codes.

These functions don't commit; callers commit once the whole change is made.
"""

from __future__ import annotations

from flask import current_app
from sqlalchemy import func

from . import audit
from .models import AuthorizationCode, Token, User, db, now
from .totp import generate_secret


def provision_user(*, username: str, actor: str, password: str | None = None,
                   display_name: str | None = None, email: str | None = None,
                   external_id: str | None = None) -> User:
    """Create an account with a fresh TOTP secret and an enrollment deadline."""
    user = User(username=username, display_name=display_name, email=email,
                external_id=external_id)
    if password:
        user.set_password(password)
    db.session.add(user)
    db.session.flush()  # assigns user.id
    issue_totp_secret(user)
    audit.record("user.provisioned", actor=actor, user_id=user.id,
                 username=username, enroll_by=user.enroll_by)
    return user


def issue_totp_secret(user: User) -> None:
    """Give the user a new, unconfirmed TOTP secret and a deadline to confirm it."""
    user.set_totp_secret(generate_secret())
    user.mfa_enrolled_at = None
    user.enroll_by = now() + int(current_app.config["MFA_ENROLLMENT_GRACE"])


def complete_enrollment(user: User, *, actor: str) -> None:
    user.mfa_enrolled_at = now()
    user.enroll_by = None
    audit.record("mfa.enrolled", actor=actor, user_id=user.id)


def disable_account(user: User, *, reason: str, actor: str) -> int:
    """Lock the account and cut off every credential. Returns tokens revoked."""
    stamp = now()
    user.active = False
    user.disabled_reason = reason
    user.set_totp_secret(None)  # destroyed: re-enabling means enrolling again
    user.mfa_enrolled_at = None
    user.enroll_by = None
    user.session_epoch += 1  # signs out every browser session
    revoked = 0
    for token in Token.query.filter_by(user_id=user.id):
        live = not token.access_token_revoked_at or (
            token.refresh_token and not token.refresh_token_revoked_at)
        token.access_token_revoked_at = token.access_token_revoked_at or stamp
        token.refresh_token_revoked_at = token.refresh_token_revoked_at or stamp
        revoked += bool(live)
    AuthorizationCode.query.filter_by(user_id=user.id).delete()
    audit.record("user.disabled", actor=actor, user_id=user.id, reason=reason,
                 tokens_revoked=revoked)
    return revoked


def reactivate_account(user: User, *, actor: str) -> None:
    """Re-enable a disabled account. The user must enroll a new TOTP secret."""
    user.active = True
    user.disabled_reason = None
    user.failed_attempts = 0
    user.locked_until = None
    issue_totp_secret(user)
    audit.record("user.reactivated", actor=actor, user_id=user.id, enroll_by=user.enroll_by)


def delete_account(user: User, *, actor: str) -> None:
    if user.active:
        disable_account(user, reason="deleted", actor=actor)
    Token.query.filter_by(user_id=user.id).delete()
    AuthorizationCode.query.filter_by(user_id=user.id).delete()
    audit.record("user.deleted", actor=actor, user_id=user.id, username=user.username)
    db.session.delete(user)


def enrollment_overdue(user: User) -> bool:
    return not user.mfa_enrolled and user.enroll_by is not None and user.enroll_by < now()


def sweep() -> list[dict]:
    """The scheduled job: disable accounts that missed their TOTP enrollment
    deadline or haven't signed in for DORMANT_AFTER seconds."""
    actions = []
    overdue = User.query.filter(
        User.active.is_(True),
        User.mfa_enrolled_at.is_(None),
        User.enroll_by.is_not(None),
        User.enroll_by < now(),
    ).all()
    for user in overdue:
        disable_account(user, reason="mfa_enrollment_overdue", actor="system:sweep")
        actions.append({"username": user.username, "reason": "mfa_enrollment_overdue"})

    cutoff = now() - int(current_app.config["DORMANT_AFTER"])
    dormant = User.query.filter(
        User.active.is_(True),
        User.mfa_enrolled_at.is_not(None),
        func.coalesce(User.last_login_at, User.mfa_enrolled_at) < cutoff,
    ).all()
    for user in dormant:
        disable_account(user, reason="dormant", actor="system:sweep")
        actions.append({"username": user.username, "reason": "dormant"})
    return actions
