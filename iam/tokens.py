"""Signed JWT access tokens (RFC 9068) and the key set that verifies them."""

from __future__ import annotations

import hashlib
import secrets
import time

from flask import current_app, g
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet, RSAKey
from joserfc.jwt import JWTClaimsRegistry


class InvalidAccessToken(Exception):
    """The token is malformed, wrongly signed, expired or not for this API."""


def signing_key() -> RSAKey:
    key = current_app.extensions.get("iam.signing_key")
    if key is None:
        pem = current_app.config["JWT_PRIVATE_KEY"]
        kid = RSAKey.import_key(pem).thumbprint()
        key = RSAKey.import_key(pem, {"kid": kid, "use": "sig", "alg": "RS256"})
        current_app.extensions["iam.signing_key"] = key
    return key


def jwks() -> dict:
    """The public key set published at /.well-known/jwks.json."""
    return KeySet([signing_key()]).as_dict(private=False)


def token_hash(value: str) -> str:
    """Tokens are stored as SHA-256 hashes, so a database leak exposes no live token."""
    return hashlib.sha256(value.encode()).hexdigest()


def generate_token(grant_type, client, user=None, scope=None, expires_in=None,
                   include_refresh_token=True) -> dict:
    """Authlib token generator: a signed JWT access token and an opaque refresh token.

    User tokens carry the sign-in's acr, amr and auth_time, which the API
    checks before allowing sensitive actions. If the token request had a
    valid DPoP proof, the token is bound to that device key (cnf.jkt).
    """
    issued_at = int(time.time())
    lifetime = expires_in or current_app.config["ACCESS_TOKEN_LIFETIME"]
    claims = {
        "iss": current_app.config["ISSUER"],
        "aud": current_app.config["API_AUDIENCE"],
        "iat": issued_at,
        "exp": issued_at + lifetime,
        "jti": secrets.token_urlsafe(16),
        "client_id": client.get_client_id(),
        "scope": scope or "",
    }
    if user is not None:
        ctx = user.auth_context
        if ctx is None:
            raise RuntimeError("no authentication context for this token")
        claims.update(sub=user.get_user_id(), acr=ctx.acr, amr=ctx.amr, auth_time=ctx.auth_time)
    else:
        claims["sub"] = client.get_client_id()  # RFC 9068 section 2.2: client credentials
    jkt = g.get("dpop_jkt")  # set by the token endpoint after checking the DPoP proof
    if jkt:
        claims["cnf"] = {"jkt": jkt}  # RFC 9449 section 6

    key = signing_key()
    token = {
        "token_type": "DPoP" if jkt else "Bearer",
        "access_token": jwt.encode({"alg": "RS256", "typ": "at+jwt", "kid": key.kid}, claims, key),
        "expires_in": lifetime,
        "scope": scope or "",
    }
    if include_refresh_token and user is not None:
        token["refresh_token"] = secrets.token_urlsafe(48)
    return token


def decode_access_token(raw: str) -> dict:
    """Verify signature, type, issuer, audience and expiry; return the claims."""
    try:
        token = jwt.decode(raw, KeySet([signing_key()]), algorithms=["RS256"])
        if str(token.header.get("typ", "")).lower() not in ("at+jwt", "application/at+jwt"):
            raise InvalidAccessToken("not an access token")
        JWTClaimsRegistry(
            iss={"essential": True, "value": current_app.config["ISSUER"]},
            aud={"essential": True, "value": current_app.config["API_AUDIENCE"]},
            exp={"essential": True},
            iat={"essential": True},
            sub={"essential": True},
            jti={"essential": True},
        ).validate(token.claims)
    except (JoseError, ValueError) as exc:
        raise InvalidAccessToken(str(exc)) from None
    return token.claims
