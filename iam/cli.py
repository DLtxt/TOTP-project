"""Command-line tools: `flask --app iam seed-demo`, `sweep`, `audit` and
`device-report`."""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone

import click
from flask.cli import with_appcontext
from werkzeug.security import generate_password_hash

from . import devices, dpop, lifecycle
from .models import AuditEvent, OAuth2Client, User, db, now

DEMO_CLIENT_ID = "demo-cli"
SCIM_CLIENT_ID = "hr-provisioning"
MDM_CLIENT_ID = "device-management"


def register(app) -> None:
    for command in (seed_demo, sweep, show_audit, device_report):
        app.cli.add_command(command)


@click.command("seed-demo")
@with_appcontext
@click.option("--password", help="Password for the demo user alice (random if omitted).")
def seed_demo(password: str | None) -> None:
    """Create the demo OAuth clients and the demo user alice.

    Safe to run again; each run issues new secrets for the machine clients.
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
    scim_secret = _machine_client(SCIM_CLIENT_ID, "HR provisioning (SCIM)", "scim:provision")
    mdm_secret = _machine_client(MDM_CLIENT_ID, "Device management (MDM)", "devices:manage")

    alice_password = None
    if User.find_by_username("alice") is None:
        alice_password = password or secrets.token_urlsafe(9)
        lifecycle.provision_user(username="alice", password=alice_password,
                                 display_name="Alice Example", email="alice@example.com",
                                 actor="cli:seed-demo")
    db.session.commit()

    click.echo(f"Demo client:  {DEMO_CLIENT_ID}  (public, PKCE, DPoP, loopback redirect)")
    click.echo(f"SCIM client:  {SCIM_CLIENT_ID}")
    click.echo(f"SCIM secret:  {scim_secret}  (shown once; run seed-demo again for a new one)")
    click.echo(f"MDM client:   {MDM_CLIENT_ID}")
    click.echo(f"MDM secret:   {mdm_secret}  (shown once; run seed-demo again for a new one)")
    if alice_password:
        click.echo(f"Demo user:    alice / {alice_password}  (must set up TOTP at first sign-in)")
    else:
        click.echo("Demo user:    alice already exists")


def _machine_client(client_id: str, name: str, scope: str) -> str:
    """Create a client-credentials client if needed and give it a new secret."""
    client = OAuth2Client.query.filter_by(client_id=client_id).first()
    if client is None:
        client = OAuth2Client(client_id=client_id, client_id_issued_at=now())
        client.set_client_metadata({
            "client_name": name,
            "grant_types": ["client_credentials"],
            "response_types": [],
            "scope": scope,
            "token_endpoint_auth_method": "client_secret_basic",
        })
        db.session.add(client)
    secret = secrets.token_urlsafe(32)
    client.client_secret = generate_password_hash(secret)
    return secret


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
        extra = " ".join(f"{key}={value if isinstance(value, str) else json.dumps(value)}"
                         for key, value in details.items())
        click.echo(f"{when}  {event.action:<26} {who:<10} {actor:<26} {extra}")


@click.command("device-report")
@with_appcontext
@click.argument("owner")
@click.argument("key_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--name", default="Demo laptop", show_default=True, help="Name for a new device.")
@click.option("--platform", default="macos", show_default=True)
@click.option("--os-version", default="26.1", show_default=True)
@click.option("--disk-encryption/--no-disk-encryption", default=True, show_default=True)
@click.option("--screen-lock/--no-screen-lock", default=True, show_default=True)
@click.option("--jailbroken/--not-jailbroken", default=False, show_default=True)
def device_report(owner: str, key_file: str, name: str, platform: str, os_version: str,
                  disk_encryption: bool, screen_lock: bool, jailbroken: bool) -> None:
    """Stand in for an MDM: enroll the device key in KEY_FILE for OWNER, or
    report the device's current state if it's already enrolled.

    KEY_FILE is a JWK file such as the demo-device-key.json that
    demo_client.py creates. Only its public key is read.
    """
    user = User.find_by_username(owner)
    if user is None:
        raise click.ClickException(f"No user named {owner}.")
    try:
        with open(key_file) as handle:
            jwk = json.load(handle)
    except (OSError, ValueError):
        raise click.ClickException(f"Couldn't read {key_file} as a JSON key file.") from None
    public_jwk = {member: jwk.get(member) for member in ("kty", "crv", "x", "y")} \
        if isinstance(jwk, dict) else jwk
    try:
        key = dpop.public_key(public_jwk)
    except ValueError:
        raise click.ClickException(f"{key_file} doesn't hold an EC P-256 key.") from None
    try:
        posture = devices.parse_posture({
            "platform": platform, "osVersion": os_version, "diskEncrypted": disk_encryption,
            "screenLock": screen_lock, "jailbroken": jailbroken})
    except devices.InvalidDevice as exc:
        raise click.ClickException(str(exc)) from None

    actor = "cli:device-report"
    device = devices.find(key.thumbprint())
    if device is None:
        device = devices.enroll_device(owner=user, public_jwk=public_jwk, posture=posture,
                                       actor=actor, name=name)
        verb = "Enrolled"
    elif device.user_id != user.id:
        raise click.ClickException("That key is enrolled for another user.")
    else:
        devices.report_posture(device, posture, actor=actor)
        verb = "Reported"
    db.session.commit()
    problems = devices.compliance_problems(device)
    status = "NOT compliant" if problems else "compliant"
    click.echo(f"{verb} {devices.label(device)} for {user.username}: {status}")
    for problem in problems:
        click.echo(f"  - {problem}")
