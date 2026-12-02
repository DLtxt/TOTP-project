"""Command-line tools: `flask --app iam seed-demo`, `sweep` and `audit`."""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone

import click
from flask.cli import with_appcontext
from werkzeug.security import generate_password_hash

from . import lifecycle
from .models import AuditEvent, OAuth2Client, User, db, now

DEMO_CLIENT_ID = "demo-cli"
SCIM_CLIENT_ID = "hr-provisioning"


def register(app) -> None:
    app.cli.add_command(seed_demo)
    app.cli.add_command(sweep)
    app.cli.add_command(show_audit)


@click.command("seed-demo")
@with_appcontext
@click.option("--password", help="Password for the demo user alice (random if omitted).")
def seed_demo(password: str | None) -> None:
    """Create the demo OAuth clients and the demo user alice.

    Safe to run again; each run issues a new secret for the SCIM client.
    """
    demo = OAuth2Client.query.filter_by(client_id=DEMO_CLIENT_ID).first()
    if demo is None:
        demo = OAuth2Client(client_id=DEMO_CLIENT_ID, client_id_issued_at=now())
        demo.set_client_metadata({
            "client_name": "Demo CLI (public client, PKCE)",
            "redirect_uris": ["http://127.0.0.1/callback"],  # any loopback port (RFC 8252)
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": "profile:read payments:write",
            "token_endpoint_auth_method": "none",
        })
        db.session.add(demo)

    scim = OAuth2Client.query.filter_by(client_id=SCIM_CLIENT_ID).first()
    if scim is None:
        scim = OAuth2Client(client_id=SCIM_CLIENT_ID, client_id_issued_at=now())
        scim.set_client_metadata({
            "client_name": "HR provisioning (SCIM)",
            "grant_types": ["client_credentials"],
            "response_types": [],
            "scope": "scim:provision",
            "token_endpoint_auth_method": "client_secret_basic",
        })
        db.session.add(scim)
    scim_secret = secrets.token_urlsafe(32)
    scim.client_secret = generate_password_hash(scim_secret)

    alice_password = None
    if User.find_by_username("alice") is None:
        alice_password = password or secrets.token_urlsafe(9)
        lifecycle.provision_user(username="alice", password=alice_password,
                                 display_name="Alice Example", email="alice@example.com",
                                 actor="cli:seed-demo")
    db.session.commit()

    click.echo(f"Demo client:  {DEMO_CLIENT_ID}  (public, PKCE, loopback redirect)")
    click.echo(f"SCIM client:  {SCIM_CLIENT_ID}")
    click.echo(f"SCIM secret:  {scim_secret}  (shown once; run seed-demo again for a new one)")
    if alice_password:
        click.echo(f"Demo user:    alice / {alice_password}  (must set up TOTP at first sign-in)")
    else:
        click.echo("Demo user:    alice already exists")


@click.command("sweep")
@with_appcontext
def sweep() -> None:
    """Disable accounts that missed TOTP enrollment or went dormant.

    Schedule it, e.g. hourly with cron.
    """
    actions = lifecycle.sweep()
    db.session.commit()
    if not actions:
        click.echo("Sweep finished: no accounts needed action.")
    for action in actions:
        click.echo(f"Disabled {action['username']}: {action['reason']}")


@click.command("audit")
@with_appcontext
@click.option("-n", "--limit", default=25, show_default=True, help="Number of events.")
def show_audit(limit: int) -> None:
    """Show the most recent audit events."""
    names = dict(db.session.query(User.id, User.username).all())
    events = AuditEvent.query.order_by(AuditEvent.id.desc()).limit(limit).all()
    for event in reversed(events):
        when = datetime.fromtimestamp(event.timestamp, timezone.utc).strftime("%H:%M:%S")
        who = names.get(event.user_id, event.user_id or "-")
        kind, colon, actor_id = event.actor.partition(":")
        actor = f"{kind}:{names.get(actor_id, actor_id)}" if colon else event.actor
        details = json.loads(event.details) if event.details else {}
        extra = " ".join(f"{key}={value}" for key, value in details.items())
        click.echo(f"{when}  {event.action:<20} {who:<10} {actor:<24} {extra}")
