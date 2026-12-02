"""Audit trail: security-relevant events are stored in the database and logged.

Callers commit, so an event is saved in the same transaction as the change
it describes.
"""

from __future__ import annotations

import json
import logging

from .models import AuditEvent, db

log = logging.getLogger("iam.audit")


def record(action: str, *, actor: str, user_id: str | None = None, **details) -> None:
    db.session.add(AuditEvent(
        action=action,
        actor=actor,
        user_id=user_id,
        details=json.dumps(details, sort_keys=True) if details else None,
    ))
    log.info("%s actor=%s user=%s %s", action, actor, user_id or "-", details or "")
