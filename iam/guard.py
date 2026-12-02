"""Protect API routes: access tokens, device binding, scopes and step-up MFA.

Errors follow RFC 6750. A token bound to a device key (DPoP, RFC 9449) only
works with a fresh DPoP proof signed by that key. While the device policy is
on, a user's token only works while their device is compliant: the API
checks on every request (devices.py). When a token is fine but its sign-in
was too weak or too long ago, the response is the RFC 9470 step-up
challenge:

    WWW-Authenticate: DPoP error="insufficient_user_authentication",
        error_description="...", acr_values="mfa", max_age="300"

which tells the client exactly what to ask the authorization server for.
"""

from __future__ import annotations

import time
from functools import wraps

from flask import current_app, g, jsonify, request

from . import audit, devices, dpop
from .models import Token, User, db
from .tokens import InvalidAccessToken, decode_access_token, token_hash

REALM = "totp-iam"
ALGS = " ".join(dpop.ALGORITHMS)


def require_oauth(scope: str, *, user_token: bool = True, step_up: bool = False):
    """Require a valid access token carrying `scope`.

    user_token: the token must act for a user (not a machine client).
    step_up: the user must have passed a TOTP check within STEP_UP_MAX_AGE seconds.
    """
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            device_policy = current_app.config["DEVICE_COMPLIANCE_REQUIRED"]
            scheme, _, raw = request.headers.get("Authorization", "").partition(" ")
            scheme, raw = scheme.lower(), raw.strip()
            if scheme not in ("bearer", "dpop") or not raw:
                if user_token and device_policy:
                    return _challenge(401, description="A device-bound (DPoP) access token is required.",
                                      scheme="DPoP", algs=ALGS)
                return _challenge(401, description="An access token is required.")
            reply = "DPoP" if scheme == "dpop" else "Bearer"  # answer in the client's scheme
            try:
                claims = decode_access_token(raw)
            except InvalidAccessToken:
                return _challenge(401, "invalid_token", "The access token is invalid or expired.",
                                  scheme=reply)

            record = Token.query.filter_by(access_token=token_hash(raw)).first()
            if record is None or record.access_token_revoked_at:
                return _challenge(401, "invalid_token", "The access token has been revoked.",
                                  scheme=reply)
            user = db.session.get(User, record.user_id) if record.user_id else None
            if record.user_id and (user is None or not user.active):
                return _challenge(401, "invalid_token", "The account is disabled.", scheme=reply)

            # Device binding: a DPoP-bound token needs a proof from its key.
            jkt = (claims.get("cnf") or {}).get("jkt")
            if jkt and scheme != "dpop":
                return _challenge(401, "invalid_token", "This token is bound to a device key: "
                                  "send it with the DPoP scheme and a DPoP proof.",
                                  scheme="DPoP", algs=ALGS)
            if jkt:
                try:
                    proof = dpop.request_proof()
                    if proof is None:
                        raise dpop.InvalidDPoPProof("Send a DPoP proof with this token.")
                    signed_by = dpop.verify(proof, method=request.method, url=request.base_url,
                                            access_token=raw)
                    if signed_by != jkt:
                        raise dpop.InvalidDPoPProof(
                            "The proof must be signed with the key this token is bound to.")
                except dpop.InvalidDPoPProof as exc:
                    return _challenge(401, "invalid_dpop_proof", str(exc), scheme="DPoP", algs=ALGS)
            elif scheme == "dpop":
                return _challenge(401, "invalid_token",
                                  "This token isn't bound to a device key; send it as a Bearer token.")

            # Device policy: a user's token only works from a compliant device.
            device = None
            if user is not None and device_policy:
                if not jkt:
                    return _challenge(401, "invalid_token", "Only tokens bound to a compliant "
                                      "device are accepted. Sign in again.", scheme="DPoP", algs=ALGS)
                device, problems = devices.check(user, jkt)
                if problems:
                    details = {"path": request.path, "problems": problems}
                    if device:
                        details["device"] = devices.label(device)
                    audit.record("token.refused", actor=f"client:{claims['client_id']}",
                                 user_id=user.id, **details)
                    db.session.commit()
                    return _challenge(401, "invalid_token", devices.describe(problems),
                                      scheme="DPoP", body={"device_problems": problems})

            if scope not in claims.get("scope", "").split():
                return _challenge(403, "insufficient_scope", f"The token needs the {scope} scope.",
                                  scheme=reply, scope=scope)
            if user_token and user is None:
                return _challenge(403, "insufficient_scope", "This API needs a token issued to a user.",
                                  scheme=reply, scope=scope)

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
                                      scheme=reply, acr_values="mfa", max_age=max_age)

            g.token_claims, g.user, g.device = claims, user, device
            return view(*args, **kwargs)
        return wrapper
    return decorator


def _challenge(status: int, error: str | None = None, description: str | None = None, *,
               scheme: str = "Bearer", body: dict | None = None, **params):
    """An error response with a WWW-Authenticate challenge. `params` go in the
    header and the JSON body; `body` only in the JSON body."""
    fields = {"realm": REALM}
    if error:  # RFC 6750 section 3.1: no error code when no token was sent
        fields["error"] = error
    if description:
        fields["error_description"] = description
    fields.update(params)
    response = jsonify({"error": error or "unauthorized", "error_description": description,
                        **params, **(body or {})})
    response.status_code = status
    response.headers["WWW-Authenticate"] = f"{scheme} " + ", ".join(
        f'{key}="{value}"' for key, value in fields.items())
    return response
