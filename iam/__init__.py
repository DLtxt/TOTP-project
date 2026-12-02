"""TOTP-IAM: an OAuth 2.0 authorization server with TOTP step-up MFA,
SCIM-driven identity lifecycle automation and device compliance.

Run it with `flask --app iam run --port 8000` (see README.md).
"""

from __future__ import annotations

import json
import os
import secrets

from cryptography.fernet import Fernet
from flask import Flask
from joserfc.jwk import RSAKey

from .models import db

DAY = 24 * 60 * 60


def create_app(config: dict | None = None, instance_path: str | None = None) -> Flask:
    app = Flask(__name__, instance_path=instance_path)
    issuer = os.environ.get("IAM_ISSUER", "http://127.0.0.1:8000").rstrip("/")
    app.config.from_mapping(
        ISSUER=issuer,
        API_AUDIENCE=issuer,
        SQLALCHEMY_DATABASE_URI="sqlite:///" + os.path.join(app.instance_path, "iam.sqlite3"),
        ACCESS_TOKEN_LIFETIME=600,
        REFRESH_TOKEN_LIFETIME=DAY,
        STEP_UP_MAX_AGE=_env_int("IAM_STEP_UP_MAX_AGE", 300),
        MFA_ENROLLMENT_GRACE=_env_int("IAM_ENROLLMENT_GRACE", 7 * DAY),
        DORMANT_AFTER=_env_int("IAM_DORMANT_AFTER", 90 * DAY),
        MAX_FAILED_ATTEMPTS=5,
        LOCKOUT_SECONDS=15 * 60,
        TOTP_ISSUER="TOTP-IAM",
        # Device policy (devices.py): users' tokens only go to compliant devices.
        DEVICE_COMPLIANCE_REQUIRED=_env_flag("IAM_REQUIRE_COMPLIANT_DEVICE", True),
        DEVICE_REPORT_MAX_AGE=_env_int("IAM_DEVICE_REPORT_MAX_AGE", 7 * DAY),
        DEVICE_MIN_OS_VERSIONS={"macos": "15.0", "windows": "10.0.26100", "ios": "18.0",
                                "android": "14"},  # other platforms aren't allowed
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if config:
        app.config.update(config)
    os.makedirs(app.instance_path, exist_ok=True)
    _load_secrets(app)

    db.init_app(app)
    from . import api, cli, device_api, oauth, scim, security, views

    oauth.init_app(app)
    for blueprint in (views.bp, oauth.bp, api.bp, scim.bp, device_api.bp):
        app.register_blueprint(blueprint)
    app.jinja_env.globals["csrf_token"] = security.csrf_token
    cli.register(app)
    with app.app_context():
        db.create_all()
    return app


def _env_int(name: str, default: int) -> int:
    value = os.environ.get(name)
    return int(value) if value else default


def _env_flag(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if not value:
        return default
    return value.strip().lower() not in ("0", "false", "no", "off")


def _load_secrets(app: Flask) -> None:
    """Take secrets from config or IAM_* environment variables. For local
    development, any still missing are generated once and kept in
    instance/secrets.json (git-ignored, readable only by you)."""
    generators = {
        "SECRET_KEY": lambda: secrets.token_hex(32),
        "TOTP_ENCRYPTION_KEY": lambda: Fernet.generate_key().decode(),
        "JWT_PRIVATE_KEY": lambda: RSAKey.generate_key(2048).as_pem(private=True).decode(),
    }
    for name in generators:
        if not app.config.get(name) and os.environ.get(f"IAM_{name}"):
            app.config[name] = os.environ[f"IAM_{name}"]
    missing = [name for name in generators if not app.config.get(name)]
    if not missing:
        return
    path = os.path.join(app.instance_path, "secrets.json")
    stored = {}
    if os.path.exists(path):
        with open(path) as handle:
            stored = json.load(handle)
    changed = False
    for name in missing:
        if name not in stored:
            stored[name] = generators[name]()
            changed = True
        app.config[name] = stored[name]
    if changed:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(stored, handle, indent=2)
