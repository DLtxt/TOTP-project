"""Identity lifecycle: SCIM provisioning, enforced TOTP enrollment,
offboarding that revokes every credential, and the scheduled sweep."""

import json
from datetime import datetime, timezone

from helpers import (DAY, MFA_SCHEMA, PASSWORD, PATCH_SCHEMA, PAYMENT, START, USER_SCHEMA,
                     location_path, token_claims, wrong_code)

from iam import lifecycle
from iam.models import AuditEvent, User, db

NEW_USER = {
    "schemas": [USER_SCHEMA],
    "userName": "bob",
    "externalId": "hr-1001",
    "displayName": "Bob Builder",
    "emails": [{"value": "bob@example.com", "type": "work", "primary": True}],
    "password": PASSWORD,
}


def iso(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat().replace("+00:00", "Z")


def patch(*operations):
    return {"schemas": [PATCH_SCHEMA], "Operations": list(operations)}


def test_scim_needs_a_provisioning_token(flow):
    assert flow.api_client.get("/scim/v2/Users").status_code == 401
    flow.enrolled_user()
    user_token = flow.password_token()["access_token"]
    assert flow.api("GET", "/scim/v2/Users", user_token).status_code == 403


def test_scim_create_sets_up_totp_enrollment(flow, app):
    response = flow.scim("POST", "/Users", NEW_USER)
    assert response.status_code == 201
    assert response.content_type == "application/scim+json"
    user = response.json
    assert response.headers["Location"] == user["meta"]["location"]
    assert user["meta"]["location"] == f"http://localhost/scim/v2/Users/{user['id']}"
    assert (user["userName"], user["active"], user["externalId"]) == ("bob", True, "hr-1001")
    assert user["emails"] == [{"value": "bob@example.com", "primary": True}]
    assert "password" not in user
    assert user[MFA_SCHEMA] == {"enrolled": False, "enrollBy": iso(START + 7 * DAY)}
    with app.app_context():
        record = User.find_by_username("bob")
        secret = record.totp_secret()
        assert len(secret) == 32
        assert secret not in record.totp_secret_encrypted  # encrypted at rest
        assert AuditEvent.query.filter_by(action="user.provisioned", user_id=record.id).count() == 1


def test_scim_rejects_duplicate_usernames_case_insensitively(flow):
    assert flow.scim("POST", "/Users", NEW_USER).status_code == 201
    response = flow.scim("POST", "/Users", {**NEW_USER, "userName": "BOB"})
    assert response.status_code == 409 and response.json["scimType"] == "uniqueness"


def test_scim_lookup_and_filter(flow):
    created = flow.scim("POST", "/Users", NEW_USER).json
    assert flow.scim("GET", f"/Users/{created['id']}").json["userName"] == "bob"
    found = flow.scim("GET", "/Users", filter='userName eq "Bob"').json
    assert found["totalResults"] == 1 and found["Resources"][0]["id"] == created["id"]
    assert flow.scim("GET", "/Users", filter='userName eq "nobody"').json["totalResults"] == 0
    response = flow.scim("GET", "/Users", filter='displayName co "Bob"')
    assert response.status_code == 400 and response.json["scimType"] == "invalidFilter"
    assert flow.scim("GET", "/Users/no-such-id").status_code == 404


def test_new_user_must_enroll_before_getting_any_token(flow):
    flow.scim("POST", "/Users", NEW_USER)
    assert location_path(flow.login("bob")) == "/enroll"
    assert location_path(flow.authorize()) == "/enroll"  # OAuth can't skip it either
    page = flow.browser.get("/enroll").get_data(as_text=True)
    assert "<svg" in page and flow.secret("bob")[:4] in page

    assert flow.post_form("/enroll", code=wrong_code(flow.secret("bob")), next="/").status_code == 401
    assert flow.enroll("bob").status_code == 302

    tokens = flow.get_tokens()
    assert token_claims(tokens["access_token"])["acr"] == "mfa"  # enrolling proved the TOTP
    user = flow.scim("GET", "/Users", filter='userName eq "bob"').json["Resources"][0]
    assert user[MFA_SCHEMA]["enrolled"] is True


def test_deactivation_cuts_off_every_credential_at_once(flow, app):
    user_id = flow.enrolled_user()
    flow.login()
    tokens = flow.mfa_token()
    assert flow.api("POST", "/api/payments", tokens["access_token"], json=PAYMENT).status_code == 201

    response = flow.scim("PATCH", f"/Users/{user_id}",
                         patch({"op": "replace", "path": "active", "value": False}))
    assert response.status_code == 200
    assert response.json["active"] is False
    assert response.json[MFA_SCHEMA] == {"enrolled": False, "disabledReason": "deprovisioned"}

    assert flow.api("GET", "/api/me", tokens["access_token"]).status_code == 401
    assert flow.refresh(tokens["refresh_token"]).status_code == 400
    assert location_path(flow.authorize()) == "/login"  # browser session is gone
    assert flow.login().status_code == 401
    with app.app_context():
        assert db.session.get(User, user_id).totp_secret_encrypted is None
        event = AuditEvent.query.filter_by(action="user.disabled", user_id=user_id).one()
        assert json.loads(event.details) == {"reason": "deprovisioned", "tokens_revoked": 1}
        assert event.actor == "scim:hr"


def test_entra_style_patch_is_understood(flow):
    user_id = flow.enrolled_user()
    response = flow.scim("PATCH", f"/Users/{user_id}", patch(
        {"op": "Replace", "value": {"active": "False", "displayName": "Alice E."}},
        {"op": "Add", "path": "title", "value": "Engineer"},  # not stored; ignored
    ))
    assert response.status_code == 200
    assert (response.json["active"], response.json["displayName"]) == (False, "Alice E.")


def test_reactivated_user_must_enroll_a_new_secret(flow):
    user_id = flow.enrolled_user()
    old_secret = flow.secret()
    flow.scim("PATCH", f"/Users/{user_id}", patch({"op": "replace", "path": "active", "value": False}))
    response = flow.scim("PATCH", f"/Users/{user_id}",
                         patch({"op": "replace", "path": "active", "value": True}))
    assert response.json["active"] is True
    assert response.json[MFA_SCHEMA]["enrolled"] is False
    assert flow.secret() != old_secret
    assert location_path(flow.login()) == "/enroll"


def test_scim_put_replaces_the_profile_but_not_the_status(flow):
    user_id = flow.scim("POST", "/Users", NEW_USER).json["id"]
    body = {"schemas": [USER_SCHEMA], "userName": "bob", "displayName": "Robert"}
    response = flow.scim("PUT", f"/Users/{user_id}", body)
    assert response.json["displayName"] == "Robert"
    assert "emails" not in response.json and response.json["active"] is True
    flow.scim("PATCH", f"/Users/{user_id}", patch({"op": "replace", "path": "active", "value": False}))
    assert flow.scim("PUT", f"/Users/{user_id}", body).json["active"] is False


def test_scim_delete_removes_the_user_but_keeps_the_audit_trail(flow, app):
    user_id = flow.scim("POST", "/Users", NEW_USER).json["id"]
    assert flow.scim("DELETE", f"/Users/{user_id}").status_code == 204
    assert flow.scim("GET", f"/Users/{user_id}").status_code == 404
    with app.app_context():
        actions = [event.action for event in AuditEvent.query.filter_by(user_id=user_id)]
    assert actions == ["user.provisioned", "user.disabled", "user.deleted"]


def test_sweep_disables_accounts_that_never_enroll(flow, app, clock):
    flow.provision("bob")
    flow.enrolled_user("alice")
    clock.advance(7 * DAY + 1)
    with app.app_context():
        actions = lifecycle.sweep()
        db.session.commit()
    assert actions == [{"username": "bob", "reason": "mfa_enrollment_overdue"}]
    bob = flow.scim("GET", "/Users", filter='userName eq "bob"').json["Resources"][0]
    assert bob["active"] is False and bob[MFA_SCHEMA]["disabledReason"] == "mfa_enrollment_overdue"


def test_signing_in_after_the_deadline_is_refused_even_before_the_sweep(flow, clock):
    flow.provision("bob")
    clock.advance(7 * DAY + 1)
    assert flow.login("bob").status_code == 401
    bob = flow.scim("GET", "/Users", filter='userName eq "bob"').json["Resources"][0]
    assert bob[MFA_SCHEMA]["disabledReason"] == "mfa_enrollment_overdue"


def test_sweep_disables_dormant_accounts(flow, app, clock):
    flow.enrolled_user("alice")
    flow.enrolled_user("carol")
    clock.advance(60 * DAY)
    flow.login("carol")  # carol keeps using her account; alice doesn't
    flow.logout()
    clock.advance(31 * DAY)
    with app.app_context():
        actions = lifecycle.sweep()
        db.session.commit()
    assert actions == [{"username": "alice", "reason": "dormant"}]


def test_sweep_command(app, flow, clock):
    flow.provision("bob")
    clock.advance(7 * DAY + 1)
    result = app.test_cli_runner().invoke(args=["sweep"])
    assert result.exit_code == 0
    assert "Disabled bob: mfa_enrollment_overdue" in result.output
    assert "no accounts needed action" in app.test_cli_runner().invoke(args=["sweep"]).output


def test_seed_demo_command_creates_working_clients(app, flow):
    runner = app.test_cli_runner()
    result = runner.invoke(args=["seed-demo", "--password", "pw-123456"])
    assert result.exit_code == 0 and "alice / pw-123456" in result.output
    issued = {line.split(":")[0]: line.split()[2] for line in result.output.splitlines()
              if " secret:" in line}
    for client_id, label, scope in (("hr-provisioning", "SCIM secret", "scim:provision"),
                                    ("device-management", "MDM secret", "devices:manage")):
        response = flow.api_client.post("/oauth/token", auth=(client_id, issued[label]),
                                        data={"grant_type": "client_credentials", "scope": scope})
        assert response.status_code == 200, client_id
    assert "alice already exists" in runner.invoke(args=["seed-demo"]).output


def test_audit_command_lists_recent_events(app, flow):
    flow.provision("bob")
    output = app.test_cli_runner().invoke(args=["audit"]).output
    assert "user.provisioned" in output and "bob" in output
