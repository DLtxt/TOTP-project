"""OAuth 2.0 authorization server, built on Authlib.

Grants: authorization code with mandatory PKCE (S256), refresh tokens with
rotation, and client credentials for machine clients such as the SCIM
provisioner and the device management system. Also token revocation
(RFC 7009), server metadata (RFC 8414) and the JWKS used to verify access
tokens.

A token request may carry a DPoP proof (RFC 9449, see dpop.py), which binds
the tokens to the device's key. While DEVICE_COMPLIANCE_REQUIRED is on, a
user's tokens only go to a device that is enrolled for them and compliant
(see devices.py).
"""

from __future__ import annotations

from authlib.integrations.flask_oauth2 import AuthorizationServer
from authlib.oauth2 import OAuth2Error
from authlib.oauth2.rfc6749 import grants
from authlib.oauth2.rfc6749.errors import InvalidRequestError, InvalidScopeError
from authlib.oauth2.rfc6749.util import scope_to_list
from authlib.oauth2.rfc7009 import RevocationEndpoint
from authlib.oauth2.rfc7636 import CodeChallenge
from flask import Blueprint, current_app, g, jsonify, request

from . import audit, devices, dpop
from .models import AuthContext, AuthorizationCode, OAuth2Client, Token, User, db, now
from .sessions import current_auth_context
from .tokens import generate_token, jwks, token_hash

SCOPES = ["profile:read", "payments:write", "scim:provision", "devices:manage"]
CLIENT_AUTH_METHODS = ["client_secret_basic", "client_secret_post", "none"]

bp = Blueprint("oauth", __name__)


class InvalidDPoPProofError(OAuth2Error):
    error = "invalid_dpop_proof"  # RFC 9449 section 5


class DeviceNotCompliantError(OAuth2Error):
    """The device policy refused the token. RFC 8628 also uses access_denied
    at the token endpoint for a refused request."""

    error = "access_denied"

    def __init__(self, problems: list[str]):
        super().__init__(description=devices.describe(problems))
        self.problems = problems

    def get_body(self):
        return [*super().get_body(), ("device_problems", self.problems)]


def authorization_server() -> AuthorizationServer:
    return current_app.extensions["iam.authorization_server"]


def init_app(app) -> None:
    app.config.setdefault("OAUTH2_SCOPES_SUPPORTED", SCOPES)
    server = AuthorizationServer(app, query_client=query_client, save_token=save_token)
    server.register_token_generator("default", generate_token)
    server.register_grant(AuthorizationCodeGrant, [StrictPKCE()])
    server.register_grant(RefreshTokenGrant)
    server.register_grant(ClientCredentialsGrant)
    server.register_endpoint(Revocation)
    app.extensions["iam.authorization_server"] = server


def query_client(client_id: str) -> OAuth2Client | None:
    return OAuth2Client.query.filter_by(client_id=client_id).first()


def save_token(token: dict, request) -> None:
    user = request.user
    ctx = user.auth_context if user else None
    client_id = request.client.get_client_id()
    jkt = g.get("dpop_jkt")
    db.session.add(Token(
        client_id=client_id,
        user_id=user.id if user else None,
        token_type=token["token_type"],
        access_token=token_hash(token["access_token"]),
        refresh_token=token_hash(token["refresh_token"]) if token.get("refresh_token") else None,
        scope=token.get("scope", ""),
        issued_at=now(),
        expires_in=token["expires_in"],
        acr=ctx.acr if ctx else None,
        amr=" ".join(ctx.amr) if ctx else None,
        auth_time=ctx.auth_time if ctx else None,
        dpop_jkt=jkt,
    ))
    details = {"grant_type": request.payload.grant_type, "scope": token.get("scope", "")}
    if ctx:
        details["acr"] = ctx.acr
    device = devices.find(jkt) if jkt else None
    if device:
        details["device"] = devices.label(device)
    audit.record("token.issued", actor=f"client:{client_id}", user_id=user.id if user else None,
                 **details)
    db.session.commit()


class StrictPKCE(CodeChallenge):
    """PKCE is required from every client, and only with S256 (RFC 9700 section 2.1.1)."""

    SUPPORTED_CODE_CHALLENGE_METHOD = ["S256"]

    def validate_code_challenge(self, grant, redirect_uri):
        if grant.request.payload.data.get("code_challenge_method") != "S256":
            raise InvalidRequestError(
                "PKCE is required: send a code_challenge with code_challenge_method=S256.")
        super().validate_code_challenge(grant, redirect_uri)


class DeviceCheck:
    """For grants that issue a user's tokens. The request's DPoP proof says
    which device is asking; while DEVICE_COMPLIANCE_REQUIRED is on, only a
    compliant device enrolled for that user gets tokens."""

    def check_device(self, user: User, bound_jkt: str | None = None) -> None:
        jkt = g.get("dpop_jkt")
        if bound_jkt and jkt != bound_jkt:
            raise InvalidDPoPProofError(
                "This refresh token is bound to another device key. Sign the proof with that key.")
        if not current_app.config["DEVICE_COMPLIANCE_REQUIRED"]:
            return
        if jkt is None:
            raise InvalidDPoPProofError("Tokens are only issued to enrolled devices. "
                                        "Send a DPoP proof signed with the device key.")
        device, problems = devices.check(user, jkt)
        if problems:
            details = {"grant_type": self.request.payload.grant_type, "problems": problems}
            if device:
                details["device"] = devices.label(device)
            audit.record("token.refused", actor=f"client:{self.request.client.get_client_id()}",
                         user_id=user.id, **details)
            db.session.commit()
            raise DeviceNotCompliantError(problems)


class AuthorizationCodeGrant(DeviceCheck, grants.AuthorizationCodeGrant):
    TOKEN_ENDPOINT_AUTH_METHODS = CLIENT_AUTH_METHODS

    def save_authorization_code(self, code, request):
        # The browser session that approved the request says how the user signed in.
        ctx = current_auth_context()
        item = AuthorizationCode(
            code=code,
            client_id=request.client.get_client_id(),
            redirect_uri=request.payload.redirect_uri,
            response_type=request.payload.response_type,
            scope=request.scope,
            user_id=request.user.id,
            code_challenge=request.payload.data.get("code_challenge"),
            code_challenge_method=request.payload.data.get("code_challenge_method"),
            acr=ctx.acr,
            amr=" ".join(ctx.amr),
            auth_time=ctx.auth_time,
        )
        db.session.add(item)
        db.session.commit()
        return item

    def query_authorization_code(self, code, client):
        item = AuthorizationCode.query.filter_by(code=code, client_id=client.get_client_id()).first()
        if item is not None and not item.is_expired():
            return item
        return None

    def delete_authorization_code(self, authorization_code):
        db.session.delete(authorization_code)
        db.session.commit()

    def authenticate_user(self, authorization_code):
        user = db.session.get(User, authorization_code.user_id)
        if user is None or not user.active:  # disabled since the code was issued
            return None
        self.check_device(user)
        user.auth_context = AuthContext.from_record(authorization_code)
        return user


class RefreshTokenGrant(DeviceCheck, grants.RefreshTokenGrant):
    TOKEN_ENDPOINT_AUTH_METHODS = CLIENT_AUTH_METHODS
    INCLUDE_NEW_REFRESH_TOKEN = True  # rotate: each refresh token works once

    def authenticate_refresh_token(self, refresh_token):
        item = Token.query.filter_by(refresh_token=token_hash(refresh_token)).first()
        if item is not None and item.is_refresh_token_active():
            return item
        return None

    def authenticate_user(self, refresh_token):
        user = db.session.get(User, refresh_token.user_id) if refresh_token.user_id else None
        if user is None or not user.active:
            return None
        # A bound refresh token only works with its device key (RFC 9449 section 5).
        self.check_device(user, bound_jkt=refresh_token.dpop_jkt)
        # Refreshing isn't signing in again: keep the original strength and time.
        user.auth_context = AuthContext.from_record(refresh_token)
        return user

    def revoke_old_credential(self, refresh_token):
        refresh_token.refresh_token_revoked_at = now()
        db.session.commit()


class ClientCredentialsGrant(grants.ClientCredentialsGrant):
    TOKEN_ENDPOINT_AUTH_METHODS = ["client_secret_basic", "client_secret_post"]

    def validate_requested_scope(self):
        # Authlib only checks the server-wide scope list here; also require
        # that the client was registered for every scope it asks for.
        super().validate_requested_scope()
        requested = set(scope_to_list(self.request.payload.scope or ""))
        allowed = set(scope_to_list(self.request.client.scope or ""))
        if not requested or not requested <= allowed:
            raise InvalidScopeError("Request one or more of the scopes this client is registered for.")


class Revocation(RevocationEndpoint):
    CLIENT_AUTH_METHODS = CLIENT_AUTH_METHODS

    def query_token(self, token_string, token_type_hint):
        hashed = token_hash(token_string)
        if token_type_hint == "access_token":
            return Token.query.filter_by(access_token=hashed).first()
        if token_type_hint == "refresh_token":
            return Token.query.filter_by(refresh_token=hashed).first()
        return Token.query.filter(
            (Token.access_token == hashed) | (Token.refresh_token == hashed)).first()

    def revoke_token(self, token, request):
        stamp = now()
        token.access_token_revoked_at = token.access_token_revoked_at or stamp
        if request.form.get("token_type_hint") != "access_token":
            token.refresh_token_revoked_at = token.refresh_token_revoked_at or stamp
        audit.record("token.revoked", actor=f"client:{request.client.get_client_id()}",
                     user_id=token.user_id)
        db.session.commit()


@bp.post("/oauth/token")
def issue_token():
    server = authorization_server()
    try:
        proof = dpop.request_proof()
        g.dpop_jkt = None
        if proof is not None:  # an empty header is a malformed proof, not a missing one
            g.dpop_jkt = dpop.verify(proof, method="POST", url=request.base_url)
    except dpop.InvalidDPoPProof as exc:
        return server.handle_error_response(None, InvalidDPoPProofError(str(exc)))
    return server.create_token_response()


@bp.post("/oauth/revoke")
def revoke_token():
    return authorization_server().create_endpoint_response(Revocation.ENDPOINT_NAME)


@bp.get("/.well-known/oauth-authorization-server")
def metadata():
    issuer = current_app.config["ISSUER"]
    return jsonify({
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/authorize",
        "token_endpoint": f"{issuer}/oauth/token",
        "revocation_endpoint": f"{issuer}/oauth/revoke",
        "jwks_uri": f"{issuer}/.well-known/jwks.json",
        "scopes_supported": SCOPES,
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
        "token_endpoint_auth_methods_supported": CLIENT_AUTH_METHODS,
        "revocation_endpoint_auth_methods_supported": CLIENT_AUTH_METHODS,
        "code_challenge_methods_supported": ["S256"],
        "dpop_signing_alg_values_supported": dpop.ALGORITHMS,
        "acr_values_supported": ["pwd", "mfa"],
    })


@bp.get("/.well-known/jwks.json")
def jwks_endpoint():
    return jsonify(jwks())
