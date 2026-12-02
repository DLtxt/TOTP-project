"""SCIM 2.0 user provisioning (RFC 7643 and RFC 7644).

An identity provider such as Okta or Microsoft Entra ID calls these endpoints
with a client-credentials token that has the scim:provision scope. Creating a
user sets up TOTP enrollment automatically; deactivating or deleting one
revokes their TOTP secret, sessions and tokens (see lifecycle.py).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from flask import Blueprint, g, jsonify, request, url_for
from sqlalchemy import func

from . import audit, lifecycle
from .guard import require_oauth
from .models import User, db

bp = Blueprint("scim", __name__, url_prefix="/scim/v2")

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
MFA_SCHEMA = "urn:totp-iam:params:scim:schemas:extension:mfa:2.0:User"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
FILTER = re.compile(r'\s*userName\s+eq\s+"((?:[^"\\]|\\.)*)"\s*', re.IGNORECASE)
MAX_PAGE = 100


class ScimError(Exception):
    def __init__(self, status: int, detail: str, scim_type: str | None = None):
        super().__init__(detail)
        self.status, self.detail, self.scim_type = status, detail, scim_type


@bp.errorhandler(ScimError)
def _scim_error(error: ScimError):
    body = {"schemas": [ERROR_SCHEMA], "status": str(error.status), "detail": error.detail}
    if error.scim_type:
        body["scimType"] = error.scim_type
    return _scim(body, error.status)


def _scim(body: dict, status: int = 200, headers: dict | None = None):
    response = jsonify(body)
    response.status_code = status
    response.content_type = "application/scim+json"
    response.headers.update(headers or {})
    return response


def _actor() -> str:
    return f"scim:{g.token_claims['client_id']}"


def _attr(data: dict, name: str, default=None):
    """SCIM attribute names are case-insensitive (RFC 7643 section 2.1)."""
    for key, value in data.items():
        if key.lower() == name.lower():
            return value
    return default


def _json_body() -> dict:
    data = request.get_json(force=True, silent=True)
    if not isinstance(data, dict):
        raise ScimError(400, "The request body must be a JSON object.", "invalidSyntax")
    return data


def _iso(timestamp: int | None) -> str | None:
    if not timestamp:
        return None
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat().replace("+00:00", "Z")


def _text(value) -> str | None:
    if not isinstance(value, str):
        return None
    return value.strip() or None


def _username(value) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ScimError(400, "userName must be a non-empty string.", "invalidValue")
    return value.strip()


def _as_bool(value) -> bool:
    if isinstance(value, bool):
        return value
    # Microsoft Entra ID sends "True"/"False" as strings.
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    raise ScimError(400, "active must be a boolean.", "invalidValue")


def _primary_email(value) -> str | None:
    if not isinstance(value, list):
        return None
    emails = [e for e in value if isinstance(e, dict) and isinstance(_attr(e, "value"), str)]
    chosen = next((e for e in emails if _attr(e, "primary") is True), emails[0] if emails else None)
    return _text(_attr(chosen, "value")) if chosen else None


def to_resource(user: User) -> dict:
    mfa = {
        "enrolled": user.mfa_enrolled,
        "enrolledAt": _iso(user.mfa_enrolled_at),
        "enrollBy": _iso(user.enroll_by),
        "disabledReason": user.disabled_reason,
    }
    resource = {
        "schemas": [USER_SCHEMA, MFA_SCHEMA],
        "id": user.id,
        "userName": user.username,
        "active": user.active,
        "meta": {
            "resourceType": "User",
            "created": _iso(user.created_at),
            "lastModified": _iso(user.updated_at),
            "location": url_for("scim.get_user", user_id=user.id, _external=True),
        },
        MFA_SCHEMA: {key: value for key, value in mfa.items() if value is not None},
    }
    if user.external_id:
        resource["externalId"] = user.external_id
    if user.display_name:
        resource["displayName"] = user.display_name
    if user.email:
        resource["emails"] = [{"value": user.email, "primary": True}]
    return resource


def _find(user_id: str) -> User:
    user = db.session.get(User, user_id)
    if user is None:
        raise ScimError(404, f"User {user_id} not found.")
    return user


def _apply(user: User, changes: dict) -> None:
    """Apply changes keyed by lower-case attribute name. Attributes this
    service doesn't store (title, addresses, ...) are ignored, as identity
    providers send many of them."""
    if "active" in changes:
        active = _as_bool(changes["active"])  # validate before changing anything
    updated = []
    if "username" in changes:
        name = _username(changes["username"])
        other = User.find_by_username(name)
        if other is not None and other.id != user.id:
            raise ScimError(409, f"userName {name} is already taken.", "uniqueness")
        user.username = name
        updated.append("userName")
    if "displayname" in changes:
        user.display_name = _text(changes["displayname"])
        updated.append("displayName")
    if "externalid" in changes:
        user.external_id = _text(changes["externalid"])
        updated.append("externalId")
    if "emails" in changes:
        user.email = _primary_email(changes["emails"])
        updated.append("emails")
    if isinstance(changes.get("password"), str) and changes["password"]:
        user.set_password(changes["password"])
        updated.append("password")
    if updated:
        audit.record("user.updated", actor=_actor(), user_id=user.id, attributes=updated)
    if "active" in changes:
        if user.active and not active:
            lifecycle.disable_account(user, reason="deprovisioned", actor=_actor())
        elif not user.active and active:
            lifecycle.reactivate_account(user, actor=_actor())


@bp.post("/Users")
@require_oauth("scim:provision", user_token=False)
def create_user():
    data = _json_body()
    username = _username(_attr(data, "userName"))
    active = _as_bool(_attr(data, "active", True))
    if User.find_by_username(username):
        raise ScimError(409, f"userName {username} is already taken.", "uniqueness")
    password = _attr(data, "password")
    user = lifecycle.provision_user(
        username=username,
        actor=_actor(),
        password=password if isinstance(password, str) and password else None,
        display_name=_text(_attr(data, "displayName")),
        email=_primary_email(_attr(data, "emails")),
        external_id=_text(_attr(data, "externalId")),
    )
    if not active:
        lifecycle.disable_account(user, reason="deprovisioned", actor=_actor())
    db.session.commit()
    resource = to_resource(user)
    return _scim(resource, 201, {"Location": resource["meta"]["location"]})


@bp.get("/Users/<user_id>")
@require_oauth("scim:provision", user_token=False)
def get_user(user_id: str):
    return _scim(to_resource(_find(user_id)))


@bp.get("/Users")
@require_oauth("scim:provision", user_token=False)
def list_users():
    query = User.query.order_by(User.created_at, User.username)
    expression = request.args.get("filter")
    if expression:
        match = FILTER.fullmatch(expression)
        if match is None:
            raise ScimError(400, 'Only filters of the form userName eq "value" are supported.',
                            "invalidFilter")
        name = re.sub(r"\\(.)", r"\1", match.group(1))
        query = query.filter(func.lower(User.username) == name.lower())
    start = max(request.args.get("startIndex", 1, type=int), 1)
    count = min(max(request.args.get("count", MAX_PAGE, type=int), 0), MAX_PAGE)
    total = query.count()
    users = query.offset(start - 1).limit(count).all()
    return _scim({
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start,
        "itemsPerPage": len(users),
        "Resources": [to_resource(user) for user in users],
    })


@bp.patch("/Users/<user_id>")
@require_oauth("scim:provision", user_token=False)
def patch_user(user_id: str):
    user = _find(user_id)
    operations = _attr(_json_body(), "Operations")
    if not isinstance(operations, list) or not operations:
        raise ScimError(400, "Operations must be a non-empty list.", "invalidSyntax")
    changes = {}
    for operation in operations:
        if not isinstance(operation, dict):
            raise ScimError(400, "Each operation must be an object.", "invalidSyntax")
        op = str(_attr(operation, "op", "")).lower()  # Entra sends "Replace"
        if op not in ("add", "replace", "remove"):
            raise ScimError(400, f"Unsupported operation {op!r}.", "invalidValue")
        path, value = _attr(operation, "path"), _attr(operation, "value")
        if op == "remove":
            value = None
        if path is None:
            if not isinstance(value, dict):
                raise ScimError(400, "An operation without a path needs an object value.",
                                "invalidSyntax")
            changes.update({key.lower(): val for key, val in value.items()})
        elif isinstance(path, str):
            path = path.lower()
            prefix = USER_SCHEMA.lower() + ":"
            changes[path[len(prefix):] if path.startswith(prefix) else path] = value
        else:
            raise ScimError(400, "path must be a string.", "invalidPath")
    _apply(user, changes)
    db.session.commit()
    return _scim(to_resource(user))


@bp.put("/Users/<user_id>")
@require_oauth("scim:provision", user_token=False)
def replace_user(user_id: str):
    user = _find(user_id)
    data = _json_body()
    changes = {
        "username": _attr(data, "userName"),
        "displayname": _attr(data, "displayName"),
        "externalid": _attr(data, "externalId"),
        "emails": _attr(data, "emails"),
        "password": _attr(data, "password"),
    }
    # Only an explicit "active" changes account status; leaving it out of a
    # profile update must not reactivate an offboarded user.
    if any(key.lower() == "active" for key in data):
        changes["active"] = _attr(data, "active")
    _apply(user, changes)
    db.session.commit()
    return _scim(to_resource(user))


@bp.delete("/Users/<user_id>")
@require_oauth("scim:provision", user_token=False)
def delete_user(user_id: str):
    lifecycle.delete_account(_find(user_id), actor=_actor())
    db.session.commit()
    return "", 204
