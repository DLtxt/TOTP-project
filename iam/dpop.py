"""DPoP (RFC 9449): tokens that only work on the device holding a key.

The client keeps a key pair on the device. With every token request and API
call it sends a DPoP proof: a short-lived JWT that names the request (method
and URL), is signed with the device key, and carries the public key in its
header. Tokens are bound to that key's RFC 7638 thumbprint (the cnf.jkt
claim), so a token copied off the device is useless without the key.
"""

from __future__ import annotations

import base64
import hashlib
import math
from urllib.parse import urlsplit

from flask import request
from joserfc import jws, jwt
from joserfc.errors import JoseError
from joserfc.jwk import ECKey
from sqlalchemy.exc import IntegrityError

from .models import SeenDPoPProof, db, now

ALGORITHMS = ["ES256"]
PROOF_WINDOW = 60  # seconds a proof's iat may be from the server's clock, either way
_PRIVATE_MEMBERS = {"d", "p", "q", "dp", "dq", "qi", "oth", "k"}


class InvalidDPoPProof(Exception):
    """The DPoP proof is missing, malformed, reused, or doesn't fit the request."""


def public_key(jwk) -> ECKey:
    """Import an EC P-256 public key (the key type ES256 uses) from a JWK.
    Raises ValueError for anything else, including a private key."""
    if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("must be an EC P-256 public key in JWK format")
    if _PRIVATE_MEMBERS & set(jwk):
        raise ValueError("must not include the private key")
    try:
        return ECKey.import_key({name: jwk.get(name) for name in ("kty", "crv", "x", "y")})
    except (JoseError, ValueError, TypeError, KeyError):
        raise ValueError("is not a valid EC P-256 key") from None


def access_token_hash(access_token: str) -> str:
    """A proof's ath claim: base64url(SHA-256(access token))."""
    digest = hashlib.sha256(access_token.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def request_proof() -> str | None:
    """The current request's DPoP header, or None."""
    values = request.headers.getlist("DPoP")
    if len(values) > 1:
        raise InvalidDPoPProof("Send only one DPoP header.")
    return values[0] if values else None


def verify(proof: str, *, method: str, url: str, access_token: str | None = None) -> str:
    """Check a DPoP proof as RFC 9449 section 4.3 describes and return the
    thumbprint of the key that signed it. Each proof is accepted only once."""
    try:
        header = jws.extract_compact(proof.encode()).headers()
    except (JoseError, ValueError, TypeError):
        raise InvalidDPoPProof("The DPoP proof is not a valid JWT.") from None
    if header.get("typ") != "dpop+jwt":
        raise InvalidDPoPProof("The proof's typ must be dpop+jwt.")
    if header.get("alg") not in ALGORITHMS:
        raise InvalidDPoPProof("Sign the proof with ES256.")
    try:
        key = public_key(header.get("jwk"))
    except ValueError:
        raise InvalidDPoPProof(
            "The proof's jwk header must be the device's EC P-256 public key.") from None
    try:
        claims = jwt.decode(proof, key, algorithms=ALGORITHMS).claims
    except (JoseError, ValueError):
        raise InvalidDPoPProof("The proof's signature doesn't match its key.") from None

    jti, iat = claims.get("jti"), claims.get("iat")
    if not isinstance(jti, str) or not 0 < len(jti) <= 256:
        raise InvalidDPoPProof("The proof needs a jti that is unique to it.")
    if claims.get("htm") != method:
        raise InvalidDPoPProof(f"The proof's htm must be {method}.")
    htu = claims.get("htu")
    if not isinstance(htu, str) or _normalize(htu) != _normalize(url):
        raise InvalidDPoPProof("The proof's htu must be this request's URL.")
    if (isinstance(iat, bool) or not isinstance(iat, (int, float)) or not math.isfinite(iat)
            or abs(now() - iat) > PROOF_WINDOW):
        raise InvalidDPoPProof("The proof's iat must be the current time. Check the device clock.")
    if access_token is not None and claims.get("ath") != access_token_hash(access_token):
        raise InvalidDPoPProof("The proof's ath must be the hash of the access token sent with it.")
    jkt = key.thumbprint()
    _remember(jkt, jti, iat)
    return jkt


def _normalize(url: str):
    """URLs compare as RFC 9449 asks: without query or fragment, with the
    scheme and host case-insensitive and default ports implied."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if port == {"http": 80, "https": 443}.get(scheme):
        port = None
    return scheme, (parts.hostname or "").lower(), port, parts.path or "/"


def _remember(jkt: str, jti: str, iat: float) -> None:
    """Replay guard: keep each accepted proof until it would be too old anyway."""
    SeenDPoPProof.query.filter(SeenDPoPProof.expires_at < now()).delete()
    proof_id = hashlib.sha256(f"{jkt}:{jti}".encode()).hexdigest()
    db.session.add(SeenDPoPProof(id=proof_id, expires_at=int(iat) + PROOF_WINDOW + 1))
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        raise InvalidDPoPProof(
            "This DPoP proof was already used. Make a new one for every request.") from None
