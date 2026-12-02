"""Device management API, called by an MDM such as Intune, Jamf or Kandji.

The MDM enrolls each device's public key for the person who uses it, then
keeps reporting the device's state. This server decides whether the device
is compliant (devices.py) and only issues tokens to compliant devices.
Calls need a client-credentials token with the devices:manage scope.

    POST   /api/devices                enroll a device key for a user
    GET    /api/devices?owner=alice    list devices, or one user's devices
    GET    /api/devices/<id>           one device and its compliance result
    PUT    /api/devices/<id>/posture   report the device's current state
    DELETE /api/devices/<id>           retire the device; its tokens are revoked
"""

from __future__ import annotations

from datetime import datetime, timezone

from flask import Blueprint, g, jsonify, request, url_for

from . import devices
from .guard import require_oauth
from .models import Device, User, db

bp = Blueprint("devices", __name__, url_prefix="/api/devices")


class ApiError(Exception):
    def __init__(self, status: int, description: str, error: str = "invalid_request"):
        super().__init__(description)
        self.status, self.description, self.error = status, description, error


@bp.errorhandler(ApiError)
def _api_error(error: ApiError):
    return jsonify(error=error.error, error_description=error.description), error.status


def _iso(timestamp: int) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat().replace("+00:00", "Z")


def to_resource(device: Device) -> dict:
    problems = devices.compliance_problems(device)
    return {
        "id": device.id,
        "owner": device.owner.username,
        "name": device.name,
        "platform": device.platform,
        "osVersion": device.os_version,
        "diskEncrypted": device.disk_encrypted,
        "screenLock": device.screen_lock,
        "jailbroken": device.jailbroken,
        "keyThumbprint": device.jkt,
        "enrolledAt": _iso(device.enrolled_at),
        "lastReportAt": _iso(device.last_report_at),
        "compliant": not problems,
        "problems": problems,
    }


def _actor() -> str:
    return f"mdm:{g.token_claims['client_id']}"


def _json_body() -> dict:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError(400, "The request body must be a JSON object.")
    return data


def _find(device_id: str) -> Device:
    device = db.session.get(Device, device_id)
    if device is None:
        raise ApiError(404, "No device has that id.", "not_found")
    return device


@bp.post("")
@require_oauth("devices:manage", user_token=False)
def enroll_device():
    data = _json_body()
    owner = data.get("owner")
    user = User.find_by_username(owner) if isinstance(owner, str) else None
    if user is None:
        raise ApiError(400, "owner must be the userName of an existing user.")
    name = data.get("name")
    if name is not None and (not isinstance(name, str) or not name.strip() or len(name) > 100):
        raise ApiError(400, "name must be a non-empty string of at most 100 characters.")
    try:
        device = devices.enroll_device(owner=user, public_jwk=data.get("publicKey"),
                                       posture=devices.parse_posture(data), actor=_actor(),
                                       name=name.strip() if name else None)
    except devices.InvalidDevice as exc:
        raise ApiError(400, str(exc)) from None
    except devices.AlreadyEnrolled as exc:
        raise ApiError(409, str(exc), "conflict") from None
    db.session.commit()
    location = url_for("devices.get_device", device_id=device.id, _external=True)
    return jsonify(to_resource(device)), 201, {"Location": location}


@bp.get("")
@require_oauth("devices:manage", user_token=False)
def list_devices():
    query = Device.query.order_by(Device.enrolled_at, Device.id)
    owner = request.args.get("owner")
    if owner is not None:
        user = User.find_by_username(owner)
        if user is None:
            return jsonify(devices=[])
        query = query.filter_by(user_id=user.id)
    return jsonify(devices=[to_resource(device) for device in query])


@bp.get("/<device_id>")
@require_oauth("devices:manage", user_token=False)
def get_device(device_id: str):
    return jsonify(to_resource(_find(device_id)))


@bp.put("/<device_id>/posture")
@require_oauth("devices:manage", user_token=False)
def report_posture(device_id: str):
    device = _find(device_id)
    try:
        posture = devices.parse_posture(_json_body(), with_platform=False)
    except devices.InvalidDevice as exc:
        raise ApiError(400, str(exc)) from None
    devices.report_posture(device, posture, actor=_actor())
    db.session.commit()
    return jsonify(to_resource(device))


@bp.delete("/<device_id>")
@require_oauth("devices:manage", user_token=False)
def retire_device(device_id: str):
    devices.retire_device(_find(device_id), actor=_actor())
    db.session.commit()
    return "", 204
