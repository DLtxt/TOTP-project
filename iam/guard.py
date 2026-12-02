"""Protect API routes with bearer tokens, scopes and step-up MFA.

Errors follow RFC 6750. When a token is valid but its sign-in was too weak or
too long ago, the response is the RFC 9470 step-up challenge:

    WWW-Authenticate: Bearer error="insufficient_user_authentication",
        error_description="...", acr_values="mfa", max_age="300"

which tells the client exactly what to ask the authorization server for.
"""

from __future__ import annotations

import time
from functools import wraps

from flask import current_app, g, jsonify, request

from . import audit
from .models import Token, User, db
from .tokens import InvalidAccessToken, decode_access_token, token_hash

REALM = "totp-iam"


def require_oauth(scope: str, *, user_token: bool = True, step_up: bool = False):
    """Require a valid access token carrying `scope`.

    user_token: the token must act for a user (not a machine client).
    step_up: the user must have passed a TOTP check within STEP_UP_MAX_AGE seconds.
    """
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            scheme, _, raw = request.headers.get("Authorization", "").partition(" ")
            raw = raw.strip()
            if scheme.lower() != "bearer" or not raw:
                return _challenge(401, description="A bearer access token is required.")
            try:
                claims = decode_access_token(raw)
            except InvalidAccessToken:
                return _challenge(401, "invalid_token", "The access token is invalid or expired.")

            record = Token.query.filter_by(access_token=token_hash(raw)).first()
            if record is None or record.access_token_revoked_at:
                return _challenge(401, "invalid_token", "The access token has been revoked.")
            user = db.session.get(User, record.user_id) if record.user_id else None
            if record.user_id and (user is None or not user.active):
                return _challenge(401, "invalid_token", "The account is disabled.")

            if scope not in claims.get("scope", "").split():
                return _challenge(403, "insufficient_scope",
                                  f"The token needs the {scope} scope.", scope=scope)
            if user_token and user is None:
                return _challenge(403, "insufficient_scope",
                                  "This API needs a token issued to a user.", scope=scope)

            if step_up:
                max_age = int(current_app.config["STEP_UP_MAX_AGE"])
                if claims.get("acr") != "mfa":
                    reason = "A different authentication level is required"
                elif time.time() - claims.get("auth_time", 0) > max_age:
                    reason = "More recent authentication is required"
                else:
                    reason = None
                if reason:
                    audit.record("step_up.required", actor=f"client:{claims['client_id']}",
                                 user_id=user.id, path=request.path, reason=reason)
                    db.session.commit()
                    return _challenge(401, "insufficient_user_authentication", reason,
                                      acr_values="mfa", max_age=max_age)

            g.token_claims = claims
            g.user = user
            return view(*args, **kwargs)
        return wrapper
    return decorator


def _challenge(status: int, error: str | None = None, description: str | None = None, **params):
    fields = {"realm": REALM}
    if error:  # RFC 6750 section 3.1: no error code when no token was sent
        fields["error"] = error
    if description:
        fields["error_description"] = description
    fields.update(params)
    body = {"error": error or "unauthorized", "error_description": description, **params}
    response = jsonify(body)
    response.status_code = status
    response.headers["WWW-Authenticate"] = "Bearer " + ", ".join(
        f'{key}="{value}"' for key, value in fields.items())
    return response
