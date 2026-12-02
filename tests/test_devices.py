"""Device compliance: tokens are bound to the device's key (DPoP, RFC 9449)
and are only issued to, and accepted from, devices that device management
reports as compliant."""

import json
import time

import pytest
from helpers import DAY, SIGNING_KEY, TOKEN_URL, Flow, make_app, make_proof, token_claims
from joserfc import jwt
from joserfc.jwk import ECKey, OctKey

from iam import devices
from iam.models import AuditEvent, Device

ME_URL = "http://localhost/api/me"


def new_key() -> ECKey:
    return ECKey.generate_key("P-256")


def audit_actions(app, prefix: str) -> list[str]:
    with app.app_context():
        events = AuditEvent.query.filter(AuditEvent.action.startswith(prefix)).order_by(AuditEvent.id)
        return [event.action for event in events]


# Binding tokens to the device key --------------------------------------------

def test_tokens_are_bound_to_the_device_key(flow):
    flow.enrolled_user()
    tokens = flow.password_token()
    assert tokens["token_type"] == "DPoP"
    assert token_claims(tokens["access_token"])["cnf"] == {"jkt": flow.device_key().thumbprint()}
    me = flow.api("GET", "/api/me", tokens["access_token"])
    assert me.status_code == 200 and me.json["device"] == "alice's laptop"


def test_a_copied_token_is_useless_without_the_device_key(flow):
    flow.enrolled_user()
    token = flow.password_token()["access_token"]
    as_bearer = flow.api_client.get("/api/me", headers={"Authorization": f"Bearer {token}"})
    assert as_bearer.status_code == 401 and as_bearer.json["error"] == "invalid_token"
    assert as_bearer.headers["WWW-Authenticate"].startswith("DPoP ")
    stolen = flow.api_client.get("/api/me", headers={
        "Authorization": f"DPoP {token}", "DPoP": make_proof(new_key(), "GET", ME_URL, token)})
    assert stolen.status_code == 401 and stolen.json["error"] == "invalid_dpop_proof"


def test_a_refresh_token_only_works_with_its_device_key(flow):
    flow.enrolled_user()
    tokens = flow.password_token()
    phone = new_key()
    flow.add_device(phone, name="alice's phone")  # another compliant device of hers
    response = flow.refresh(tokens["refresh_token"], key=phone)
    assert response.status_code == 400 and response.json["error"] == "invalid_dpop_proof"
    assert flow.refresh(tokens["refresh_token"]).status_code == 200


# Checking DPoP proofs --------------------------------------------------------

def _hs256_proof(key):
    claims = {"jti": "x", "htm": "POST", "htu": TOKEN_URL, "iat": int(time.time())}
    header = {"typ": "dpop+jwt", "alg": "HS256", "jwk": key.as_dict(private=False)}
    return jwt.encode(header, claims, OctKey.generate_key(256))


BAD_PROOFS = {
    "wrong typ": lambda key: make_proof(key, header={"typ": "JWT"}),
    "symmetric algorithm": _hs256_proof,
    "private key in the header": lambda key: make_proof(key, header={"jwk": key.as_dict(private=True)}),
    "signed by another key": lambda key: make_proof(key, signer=new_key()),
    "wrong method": lambda key: make_proof(key, "GET"),
    "wrong URL": lambda key: make_proof(key, url="http://localhost/oauth/revoke"),
    "too old": lambda key: make_proof(key, iat=int(time.time()) - 61),
    "from the future": lambda key: make_proof(key, iat=int(time.time()) + 61),
    "no jti": lambda key: make_proof(key, jti=None),
    "not a JWT": lambda key: "not-a-jwt",
    "empty": lambda key: "",
}


@pytest.mark.parametrize("problem", BAD_PROOFS)
def test_the_token_endpoint_rejects_bad_dpop_proofs(flow, problem):
    flow.enrolled_user()
    flow.login()
    code = flow.code_from(flow.authorize())
    response = flow.exchange(code, proof=BAD_PROOFS[problem](flow.device_key()))
    assert response.status_code == 400 and response.json["error"] == "invalid_dpop_proof"
    assert flow.exchange(code).status_code == 200  # the code itself was fine


def test_a_token_request_without_a_dpop_proof_is_refused(flow):
    flow.enrolled_user()
    flow.login()
    response = flow.exchange(flow.code_from(flow.authorize()), dpop=False)
    assert response.status_code == 400 and response.json["error"] == "invalid_dpop_proof"


def test_each_dpop_proof_works_only_once(flow):
    flow.enrolled_user()
    token = flow.password_token()["access_token"]
    headers = {"Authorization": f"DPoP {token}",
               "DPoP": make_proof(flow.device_key(), "GET", ME_URL, token)}
    assert flow.api_client.get("/api/me", headers=headers).status_code == 200
    replay = flow.api_client.get("/api/me", headers=headers)
    assert replay.status_code == 401 and replay.json["error"] == "invalid_dpop_proof"


def test_api_proofs_must_match_the_token_and_come_alone(flow):
    flow.enrolled_user()
    token = flow.password_token()["access_token"]
    key = flow.device_key()
    for ath in (None, "wrong"):  # ath: the hash of the token the proof is sent with
        response = flow.api_client.get("/api/me", headers={
            "Authorization": f"DPoP {token}", "DPoP": make_proof(key, "GET", ME_URL, token, ath=ath)})
        assert response.json["error"] == "invalid_dpop_proof"
    two_proofs = [("Authorization", f"DPoP {token}"),
                  ("DPoP", make_proof(key, "GET", ME_URL, token)),
                  ("DPoP", make_proof(key, "GET", ME_URL, token))]
    assert flow.api_client.get("/api/me", headers=two_proofs).json["error"] == "invalid_dpop_proof"


# The device policy -----------------------------------------------------------

def test_an_unenrolled_device_gets_no_token(flow, app):
    flow.enrolled_user()
    flow.login()
    response = flow.exchange(flow.code_from(flow.authorize()), key=new_key())
    assert response.status_code == 400 and response.json["error"] == "access_denied"
    assert response.json["device_problems"] == [devices.NOT_ENROLLED]
    assert audit_actions(app, "token.") == ["token.refused"]


def test_another_users_device_gets_no_token(flow):
    flow.enrolled_user("bob")
    bobs_laptop = flow.device_key("bob")
    flow.enrolled_user("alice")
    flow.login("alice")
    response = flow.exchange(flow.code_from(flow.authorize()), key=bobs_laptop)
    assert response.json["device_problems"] == [devices.NOT_ENROLLED]


def test_a_noncompliant_device_gets_no_token_and_is_told_why(flow):
    flow.enrolled_user()
    flow.report(os_version="14.6", disk_encrypted=False)
    flow.login()
    response = flow.exchange(flow.code_from(flow.authorize()))
    assert response.json["error"] == "access_denied"
    assert response.json["device_problems"] == [
        "OS version 14.6 is older than the required 15.0", "disk encryption is off"]
    assert response.json["error_description"] == (
        "This device doesn't meet the device policy: OS version 14.6 is older than the "
        "required 15.0; disk encryption is off.")


def test_access_stops_while_the_device_is_out_of_compliance(flow, app):
    flow.enrolled_user()
    tokens = flow.password_token()
    flow.report(screen_lock=False)
    response = flow.api("GET", "/api/me", tokens["access_token"])
    assert response.status_code == 401 and response.json["error"] == "invalid_token"
    assert response.json["device_problems"] == ["screen lock is off"]
    assert flow.refresh(tokens["refresh_token"]).json["error"] == "access_denied"
    flow.report()  # fixed: the same tokens work again
    assert flow.api("GET", "/api/me", tokens["access_token"]).status_code == 200
    assert flow.refresh(tokens["refresh_token"]).status_code == 200
    assert audit_actions(app, "device.compliance_changed") == ["device.compliance_changed"] * 2


def test_a_device_that_stops_reporting_is_no_longer_trusted(flow, clock):
    flow.enrolled_user()
    flow.device_key()  # enrolled now; then device management goes quiet
    clock.advance(7 * DAY + 1)
    flow.login()
    response = flow.exchange(flow.code_from(flow.authorize()))
    assert response.json["device_problems"] == [
        "device management hasn't reported on this device in 7 days"]
    flow.report()
    assert flow.get_tokens()["token_type"] == "DPoP"


def test_retiring_a_device_revokes_its_tokens(flow, app):
    flow.enrolled_user()
    tokens = flow.password_token()
    device_id = flow.mdm("GET", owner="alice").json["devices"][0]["id"]
    assert flow.mdm("DELETE", f"/{device_id}").status_code == 204
    response = flow.api("GET", "/api/me", tokens["access_token"])
    assert response.json["error_description"] == "The access token has been revoked."
    assert flow.refresh(tokens["refresh_token"]).json["error"] == "invalid_grant"
    with app.app_context():
        event = AuditEvent.query.filter_by(action="device.retired").one()
        assert json.loads(event.details)["tokens_revoked"] == 1


def test_deleting_a_user_retires_their_devices(flow, app):
    user_id = flow.enrolled_user()
    flow.device_key()
    assert flow.scim("DELETE", f"/Users/{user_id}").status_code == 204
    with app.app_context():
        assert Device.query.count() == 0
        event = AuditEvent.query.filter_by(action="device.retired").one()
        assert json.loads(event.details)["reason"] == "owner_deleted"


def test_the_device_policy_can_be_turned_off(tmp_path, clock):
    flow = Flow(make_app(tmp_path, DEVICE_COMPLIANCE_REQUIRED=False), clock)
    flow.enrolled_user()
    flow.login()
    response = flow.exchange(flow.code_from(flow.authorize()), dpop=False)
    assert response.status_code == 200 and response.json["token_type"] == "Bearer"
    assert flow.api("GET", "/api/me", response.json["access_token"]).status_code == 200


# Device management API -------------------------------------------------------

def test_the_device_api_needs_the_devices_manage_scope(flow):
    assert flow.api_client.get("/api/devices").status_code == 401
    scim_token = flow.client_credentials("scim:provision").json["access_token"]
    assert flow.api("GET", "/api/devices", scim_token).status_code == 403
    flow.enrolled_user()
    user_token = flow.password_token()["access_token"]
    assert flow.api("GET", "/api/devices", user_token).status_code == 403


def test_mdm_enrolls_a_device_and_reports_its_state(flow, app):
    flow.provision()
    key = new_key()
    response = flow.mdm("POST", body={
        "owner": "alice", "name": "Alice's MacBook", "publicKey": key.as_dict(private=False),
        "platform": "macOS", "osVersion": "26.1",
        "diskEncrypted": True, "screenLock": True, "jailbroken": False})
    assert response.status_code == 201
    device = response.json
    assert response.headers["Location"] == f"http://localhost/api/devices/{device['id']}"
    assert (device["owner"], device["platform"], device["keyThumbprint"]) == (
        "alice", "macos", key.thumbprint())
    assert (device["compliant"], device["problems"]) == (True, [])

    report = {"osVersion": "26.2", "diskEncrypted": True, "screenLock": True, "jailbroken": True}
    response = flow.mdm("PUT", f"/{device['id']}/posture", report)
    assert (response.json["compliant"], response.json["problems"]) == (
        False, ["the device is jailbroken or rooted"])
    assert response.json["osVersion"] == "26.2"
    assert flow.mdm("GET", f"/{device['id']}").json["compliant"] is False
    assert [d["id"] for d in flow.mdm("GET", owner="alice").json["devices"]] == [device["id"]]
    assert flow.mdm("GET", owner="nobody").json["devices"] == []
    assert audit_actions(app, "device.") == ["device.enrolled", "device.compliance_changed"]


def test_mdm_input_is_validated(flow):
    flow.provision()
    key = new_key()
    good = {"owner": "alice", "publicKey": key.as_dict(private=False), "platform": "macos",
            "osVersion": "26.1", "diskEncrypted": True, "screenLock": True, "jailbroken": False}
    bad_changes = [
        {"owner": "nobody"},
        {"publicKey": None},
        {"publicKey": key.as_dict(private=True)},  # the MDM must never handle private keys
        {"publicKey": SIGNING_KEY.as_dict(private=False)},  # RSA, not EC P-256
        {"publicKey": ECKey.generate_key("P-384").as_dict(private=False)},
        {"platform": "mac os"},
        {"osVersion": "twenty-six"},
        {"diskEncrypted": "yes"},
    ]
    for change in bad_changes:
        response = flow.mdm("POST", body={**good, **change})
        assert response.status_code == 400 and response.json["error"] == "invalid_request", change
    assert flow.mdm("POST", body=good).status_code == 201
    assert flow.mdm("POST", body=good).status_code == 409  # the same key twice
    assert flow.mdm("GET", "/no-such-device").status_code == 404
    assert flow.mdm("PUT", "/no-such-device/posture", good).status_code == 404
    assert flow.mdm("DELETE", "/no-such-device").status_code == 404


def test_device_report_command_stands_in_for_an_mdm(app, flow, tmp_path):
    flow.provision("alice")
    flow.provision("bob")
    key_file = tmp_path / "device-key.json"
    key_file.write_text(json.dumps(new_key().as_dict(private=True)))
    runner = app.test_cli_runner()
    result = runner.invoke(args=["device-report", "alice", str(key_file)])
    assert result.exit_code == 0, result.output
    assert "Enrolled Demo laptop for alice: compliant" in result.output
    result = runner.invoke(args=["device-report", "alice", str(key_file), "--no-disk-encryption"])
    assert "Reported Demo laptop for alice: NOT compliant" in result.output
    assert "  - disk encryption is off" in result.output
    result = runner.invoke(args=["device-report", "bob", str(key_file)])
    assert result.exit_code == 1 and "enrolled for another user" in result.output
    assert runner.invoke(args=["device-report", "nobody", str(key_file)]).exit_code == 1
    not_a_key = tmp_path / "notes.txt"
    not_a_key.write_text("not json")
    result = runner.invoke(args=["device-report", "alice", str(not_a_key)])
    assert result.exit_code == 1 and "Couldn't read" in result.output
