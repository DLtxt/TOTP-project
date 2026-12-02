"""Database models: users, OAuth clients, codes and tokens, devices, and the audit log.

All timestamps are Unix seconds, the same unit JWT claims use.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from urllib.parse import urlsplit

from authlib.integrations.sqla_oauth2 import (
    OAuth2AuthorizationCodeMixin,
    OAuth2ClientMixin,
    OAuth2TokenMixin,
)
from flask import current_app
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import func
from werkzeug.security import check_password_hash, generate_password_hash

from . import security
from .totp import TOTP

db = SQLAlchemy()

AUTHORIZATION_CODE_LIFETIME = 60  # seconds; clients redeem codes immediately


def now() -> int:
    return int(time.time())


@dataclass
class AuthContext:
    """How and when the user signed in. Copied into every code and token."""

    acr: str  # assurance level: "pwd" (password only) or "mfa" (password + TOTP)
    amr: list[str]  # methods used (RFC 8176): ["pwd"] or ["pwd", "otp"]
    auth_time: int

    @classmethod
    def from_record(cls, record) -> AuthContext:
        return cls(record.acr, (record.amr or "").split(), record.auth_time)


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    username = db.Column(db.String(255), unique=True, nullable=False)
    display_name = db.Column(db.String(255))
    email = db.Column(db.String(255))
    external_id = db.Column(db.String(255))
    password_hash = db.Column(db.String(255))
    active = db.Column(db.Boolean, nullable=False, default=True)
    disabled_reason = db.Column(db.String(64))
    # TOTP secret, encrypted at rest. Pending until the user confirms a code.
    totp_secret_encrypted = db.Column(db.Text)
    totp_last_counter = db.Column(db.Integer)  # last accepted time step (replay guard)
    mfa_enrolled_at = db.Column(db.Integer)
    enroll_by = db.Column(db.Integer)
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.Integer)
    last_login_at = db.Column(db.Integer)
    # Bumped to sign the user out of every browser session at once.
    session_epoch = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.Integer, nullable=False, default=now)
    updated_at = db.Column(db.Integer, nullable=False, default=now, onupdate=now)

    # Set while a token is being issued; never stored.
    auth_context = None

    @classmethod
    def find_by_username(cls, username: str) -> User | None:
        """userName is case-insensitive, as in SCIM."""
        return cls.query.filter(func.lower(cls.username) == username.lower()).first()

    def get_user_id(self) -> str:
        return self.id

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return bool(self.password_hash) and check_password_hash(self.password_hash, password)

    @property
    def mfa_enrolled(self) -> bool:
        return self.mfa_enrolled_at is not None

    def set_totp_secret(self, base32_secret: str | None) -> None:
        self.totp_secret_encrypted = security.encrypt(base32_secret) if base32_secret else None
        self.totp_last_counter = None

    def totp_secret(self) -> str | None:
        if not self.totp_secret_encrypted:
            return None
        return security.decrypt(self.totp_secret_encrypted)

    def totp(self) -> TOTP | None:
        secret = self.totp_secret()
        return TOTP(secret) if secret else None

    def is_locked_out(self) -> bool:
        return self.locked_until is not None and self.locked_until > now()


class OAuth2Client(db.Model, OAuth2ClientMixin):
    __tablename__ = "oauth2_clients"

    id = db.Column(db.Integer, primary_key=True)
    client_secret = db.Column(db.String(255))  # a password hash, never the secret

    def check_client_secret(self, client_secret: str) -> bool:
        return bool(self.client_secret) and check_password_hash(self.client_secret, client_secret)

    def check_redirect_uri(self, redirect_uri: str) -> bool:
        if redirect_uri in self.redirect_uris:
            return True
        # RFC 8252 section 7.3: native apps listen on a loopback port picked at
        # run time, so a registered loopback redirect matches any port.
        return any(_matches_loopback(uri, redirect_uri) for uri in self.redirect_uris)


def _matches_loopback(registered: str, requested: str) -> bool:
    try:
        reg, req = urlsplit(registered), urlsplit(requested)
        req.port  # raises ValueError for a malformed port
    except ValueError:
        return False
    return (
        reg.scheme == req.scheme == "http"
        and reg.hostname in ("127.0.0.1", "::1")
        and req.hostname == reg.hostname
        and req.username is None
        and (req.path, req.query, req.fragment) == (reg.path, reg.query, "")
    )


class AuthorizationCode(db.Model, OAuth2AuthorizationCodeMixin):
    __tablename__ = "oauth2_codes"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.String(36), db.ForeignKey("users.id"), nullable=False)
    # The mixin's auth_time holds the user's sign-in time (it can be minutes
    # old), so the code's own age is tracked separately.
    issued_at = db.Column(db.Integer, nullable=False, default=now)

    def is_expired(self) -> bool:
        return self.issued_at + AUTHORIZATION_CODE_LIFETIME < now()


class Token(db.Model, OAuth2TokenMixin):
    """Issued tokens. Only SHA-256 hashes of token values are stored."""

    __tablename__ = "oauth2_tokens"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.String(36), db.ForeignKey("users.id"))
    acr = db.Column(db.String(16))
    amr = db.Column(db.String(64))
    auth_time = db.Column(db.Integer)
    # Thumbprint of the device key these tokens are bound to (DPoP), if any.
    dpop_jkt = db.Column(db.String(64), index=True)

    def is_refresh_token_active(self) -> bool:
        if not self.refresh_token or self.refresh_token_revoked_at:
            return False
        return now() < self.issued_at + current_app.config["REFRESH_TOKEN_LIFETIME"]

    def revoke(self) -> bool:
        """Revoke the access and refresh token. True if either still worked."""
        live = not self.access_token_revoked_at or (
            bool(self.refresh_token) and not self.refresh_token_revoked_at)
        stamp = now()
        self.access_token_revoked_at = self.access_token_revoked_at or stamp
        self.refresh_token_revoked_at = self.refresh_token_revoked_at or stamp
        return live


class Device(db.Model):
    """A device enrolled by device management (MDM): identified by the
    thumbprint of its key, with the state the MDM last reported."""

    __tablename__ = "devices"

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = db.Column(db.String(36), db.ForeignKey("users.id"), nullable=False, index=True)
    jkt = db.Column(db.String(64), unique=True, nullable=False)  # RFC 7638 key thumbprint
    public_jwk = db.Column(db.Text, nullable=False)
    name = db.Column(db.String(100))
    platform = db.Column(db.String(20), nullable=False)
    os_version = db.Column(db.String(32), nullable=False)
    disk_encrypted = db.Column(db.Boolean, nullable=False)
    screen_lock = db.Column(db.Boolean, nullable=False)
    jailbroken = db.Column(db.Boolean, nullable=False)
    enrolled_by = db.Column(db.String(255), nullable=False)
    enrolled_at = db.Column(db.Integer, nullable=False, default=now)
    last_report_at = db.Column(db.Integer, nullable=False, default=now)

    owner = db.relationship(User)


class SeenDPoPProof(db.Model):
    """DPoP proofs already accepted, kept until they'd be too old to use
    anyway, so none can be replayed."""

    __tablename__ = "dpop_seen_proofs"

    id = db.Column(db.String(64), primary_key=True)  # SHA-256 of key thumbprint and jti
    expires_at = db.Column(db.Integer, nullable=False, index=True)


class AuditEvent(db.Model):
    __tablename__ = "audit_events"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.Integer, nullable=False, default=now, index=True)
    actor = db.Column(db.String(255), nullable=False)
    action = db.Column(db.String(64), nullable=False, index=True)
    user_id = db.Column(db.String(36), index=True)  # not a foreign key: outlives deleted users
    details = db.Column(db.Text)
