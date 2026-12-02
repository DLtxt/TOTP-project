"""Device compliance: tokens only go to managed, healthy devices.

This is the "require a compliant device" rule of Microsoft Entra ID's
Conditional Access (Okta calls it device assurance). A device management
system (MDM) enrolls each device's public key for the person who uses it,
then keeps reporting the device's state: OS version, disk encryption,
screen lock and jailbreak status (see device_api.py). Tokens are bound to
the device key with DPoP (dpop.py) and are only issued while the device
passes the policy below. The API checks again on every request, so access
stops as soon as a report shows a problem, or when the reports stop coming.
"""

from __future__ import annotations

import json
import re

from flask import current_app

from . import audit
from .dpop import public_key
from .models import Device, Token, User, db, now

NOT_ENROLLED = "this device isn't enrolled in device management for this account"
_PLATFORM = re.compile(r"[a-z][a-z0-9_-]{0,19}")
_OS_VERSION = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}")
_FLAGS = (("disk_encrypted", "diskEncrypted"), ("screen_lock", "screenLock"),
          ("jailbroken", "jailbroken"))


class InvalidDevice(ValueError):
    """A device enrollment or report that can't be accepted."""


class AlreadyEnrolled(Exception):
    """The key is already enrolled as a device."""


def parse_posture(data: dict, *, with_platform: bool = True) -> dict:
    """Validate an MDM report (JSON field names) and return model field values."""
    posture = {}
    if with_platform:
        platform = data.get("platform")
        if not isinstance(platform, str) or not _PLATFORM.fullmatch(platform.lower()):
            raise InvalidDevice(
                "platform must be a short name such as macos, windows, ios or android.")
        posture["platform"] = platform.lower()
    version = data.get("osVersion")
    if not isinstance(version, str) or not _OS_VERSION.fullmatch(version):
        raise InvalidDevice("osVersion must be a version number such as 15.2 or 10.0.26100.")
    posture["os_version"] = version
    for field, name in _FLAGS:
        if not isinstance(data.get(name), bool):
            raise InvalidDevice(f"{name} must be true or false.")
        posture[field] = data[name]
    return posture


def find(jkt: str) -> Device | None:
    return Device.query.filter_by(jkt=jkt).first()


def label(device: Device) -> str:
    return device.name or f"device {device.id[:8]}"


def enroll_device(*, owner: User, public_jwk, posture: dict, actor: str,
                  name: str | None = None) -> Device:
    """Enroll a device's public key for its owner, with the device's current state."""
    try:
        key = public_key(public_jwk)
    except ValueError as exc:
        raise InvalidDevice(f"publicKey {exc}.") from None
    jkt = key.thumbprint()
    if find(jkt) is not None:
        raise AlreadyEnrolled("This key is already enrolled as a device.")
    device = Device(user_id=owner.id, jkt=jkt, public_jwk=json.dumps(key.as_dict(private=False)),
                    name=name, enrolled_by=actor, enrolled_at=now())
    _apply(device, posture)
    db.session.add(device)
    db.session.flush()  # assigns device.id
    problems = compliance_problems(device)
    audit.record("device.enrolled", actor=actor, user_id=owner.id, device=label(device),
                 compliant=not problems, problems=problems)
    return device


def report_posture(device: Device, posture: dict, *, actor: str) -> list[str]:
    """Record the MDM's latest report on a device. Audited when the result changes."""
    before = compliance_problems(device)
    _apply(device, posture)
    after = compliance_problems(device)
    if after != before:
        audit.record("device.compliance_changed", actor=actor, user_id=device.user_id,
                     device=label(device), compliant=not after, problems=after)
    return after


def retire_device(device: Device, *, actor: str, reason: str = "retired") -> int:
    """Remove a device (lost, wiped or replaced) and revoke the tokens bound
    to its key. Returns the number of tokens revoked."""
    revoked = sum(token.revoke() for token in Token.query.filter_by(dpop_jkt=device.jkt))
    audit.record("device.retired", actor=actor, user_id=device.user_id, device=label(device),
                 reason=reason, tokens_revoked=revoked)
    db.session.delete(device)
    return revoked


def check(user: User, jkt: str | None) -> tuple[Device | None, list[str]]:
    """The device behind a DPoP key, and what keeps it from getting this
    user's tokens (nothing, if the list is empty)."""
    device = find(jkt) if jkt else None
    if device is None or device.user_id != user.id:
        return None, [NOT_ENROLLED]
    return device, compliance_problems(device)


def compliance_problems(device: Device) -> list[str]:
    """Evaluate the device policy against the device's last report."""
    config = current_app.config
    problems = []
    minimum = config["DEVICE_MIN_OS_VERSIONS"].get(device.platform)
    if minimum is None:
        problems.append(f"{device.platform} devices aren't supported")
    elif _version(device.os_version) < _version(minimum):
        problems.append(f"OS version {device.os_version} is older than the required {minimum}")
    if not device.disk_encrypted:
        problems.append("disk encryption is off")
    if not device.screen_lock:
        problems.append("screen lock is off")
    if device.jailbroken:
        problems.append("the device is jailbroken or rooted")
    max_age = int(config["DEVICE_REPORT_MAX_AGE"])
    if now() - device.last_report_at > max_age:
        problems.append(f"device management hasn't reported on this device in {_duration(max_age)}")
    return problems


def describe(problems: list[str]) -> str:
    return "This device doesn't meet the device policy: " + "; ".join(problems) + "."


def _apply(device: Device, posture: dict) -> None:
    for field, value in posture.items():
        setattr(device, field, value)
    device.last_report_at = now()


def _version(text: str) -> tuple[int, ...]:
    parts = [int(part) for part in text.split(".")]
    return tuple(parts + [0] * (4 - len(parts)))


def _duration(seconds: int) -> str:
    for unit, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
        if seconds >= size and seconds % size == 0:
            count = seconds // size
            return f"{count} {unit}" + ("" if count == 1 else "s")
    return f"{seconds} seconds"
