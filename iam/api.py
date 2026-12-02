"""Demo API: a low-risk endpoint, and a payment endpoint guarded by step-up MFA."""

from __future__ import annotations

import math
import secrets

from flask import Blueprint, g, jsonify, request

from . import audit, devices
from .guard import require_oauth
from .models import db

bp = Blueprint("api", __name__, url_prefix="/api")


@bp.get("/me")
@require_oauth("profile:read")
def me():
    user, claims = g.user, g.token_claims
    return jsonify(
        id=user.id,
        username=user.username,
        display_name=user.display_name,
        email=user.email,
        assurance=claims.get("acr"),
        signed_in_with=claims.get("amr"),
        auth_time=claims.get("auth_time"),
        device=devices.label(g.device) if g.device else None,
    )


@bp.post("/payments")
@require_oauth("payments:write", step_up=True)
def create_payment():
    body = request.get_json(silent=True) or {}
    amount, payee = body.get("amount"), body.get("to")
    valid_amount = (isinstance(amount, (int, float)) and not isinstance(amount, bool)
                    and math.isfinite(amount) and amount > 0)
    if not valid_amount or not isinstance(payee, str) or not payee.strip():
        return jsonify(error="invalid_request",
                       error_description="Send a positive 'amount' and a 'to' name."), 400
    payment_id = "pay_" + secrets.token_hex(6)
    audit.record("payment.created", actor=f"user:{g.user.id}", user_id=g.user.id,
                 payment_id=payment_id, amount=amount, to=payee.strip())
    db.session.commit()
    return jsonify(id=payment_id, status="approved", amount=amount, to=payee.strip()), 201
