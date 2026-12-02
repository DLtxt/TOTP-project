"""Browser sign-in sessions and the authentication context they carry."""

from __future__ import annotations

import time

from flask import session

from .models import AuthContext, User, db


def current_user() -> User | None:
    """The signed-in user, or None if there is no session or it was revoked."""
    user_id = session.get("user_id")
    if not user_id:
        return None
    user = db.session.get(User, user_id)
    if user is None or not user.active or session.get("epoch") != user.session_epoch:
        session.clear()
        return None
    return user


def current_auth_context() -> AuthContext:
    return AuthContext(session["acr"], list(session["amr"]), session["auth_time"])


def start_session(user: User) -> None:
    """A password sign-in starts a fresh session at the "pwd" level."""
    session.clear()
    session.update(user_id=user.id, epoch=user.session_epoch,
                   acr="pwd", amr=["pwd"], auth_time=int(time.time()))


def record_mfa() -> None:
    """A TOTP code was just verified: raise the session to the "mfa" level."""
    session.update(acr="mfa", amr=["pwd", "otp"], auth_time=int(time.time()))
