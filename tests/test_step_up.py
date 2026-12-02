"""Step-up MFA (RFC 9470): the payments API needs a TOTP check from the last
five minutes, and says exactly that when a token doesn't have one."""

from demo_client import parse_challenge
from helpers import PAYMENT, location_path, location_query, token_claims, wrong_code
from joserfc import jwt
from joserfc.jwk import RSAKey


def test_password_only_token_gets_the_step_up_challenge(flow):
    flow.enrolled_user()
    tokens = flow.password_token()
    assert flow.api("GET", "/api/me", tokens["access_token"]).json["assurance"] == "pwd"
    response = flow.api("POST", "/api/payments", tokens["access_token"], json=PAYMENT)
    assert response.status_code == 401
    assert parse_challenge(response.headers["WWW-Authenticate"]) == {
        "realm": "totp-iam",
        "error": "insufficient_user_authentication",
        "error_description": "A different authentication level is required",
        "acr_values": "mfa",
        "max_age": "300",
    }


def test_answering_the_challenge_with_a_totp_code_unlocks_payments(flow):
    flow.enrolled_user()
    flow.password_token()
    # The client asks again with the challenge's acr_values and max_age ...
    response = flow.authorize(acr_values="mfa", max_age="300")
    assert location_path(response) == "/mfa"
    next_url = location_query(response)["next"]
    # ... the user types a TOTP code ...
    response = flow.submit_mfa(next=next_url)
    assert response.headers["Location"] == next_url
    tokens = flow.exchange(flow.code_from(flow.browser.get(next_url))).json
    claims = token_claims(tokens["access_token"])
    assert (claims["acr"], claims["amr"]) == ("mfa", ["pwd", "otp"])
    # ... and the payment goes through.
    response = flow.api("POST", "/api/payments", tokens["access_token"], json=PAYMENT)
    assert response.status_code == 201
    assert response.json["status"] == "approved" and response.json["to"] == "bob"


def test_a_totp_check_older_than_max_age_must_be_repeated(flow, clock):
    flow.enrolled_user()
    flow.login()
    tokens = flow.mfa_token()
    assert flow.api("POST", "/api/payments", tokens["access_token"], json=PAYMENT).status_code == 201
    clock.advance(301)
    response = flow.api("POST", "/api/payments", tokens["access_token"], json=PAYMENT)
    challenge = parse_challenge(response.headers["WWW-Authenticate"])
    assert response.status_code == 401
    assert challenge["error_description"] == "More recent authentication is required"
    # The session's TOTP check is too old as well, so the user is asked again.
    assert location_path(flow.authorize(acr_values="mfa", max_age="300")) == "/mfa"
    fresh = flow.mfa_token()
    assert flow.api("POST", "/api/payments", fresh["access_token"], json=PAYMENT).status_code == 201


def test_the_session_is_reused_while_the_totp_check_is_recent(flow, clock):
    flow.enrolled_user()
    flow.login()
    flow.mfa_token()
    clock.advance(120)
    response = flow.authorize(acr_values="mfa", max_age="300")
    assert response.headers["Location"].startswith("http://127.0.0.1:5555/callback?code=")


def test_scope_is_checked_before_step_up(flow):
    flow.enrolled_user()
    flow.login()
    tokens = flow.get_tokens(scope="profile:read")
    response = flow.api("POST", "/api/payments", tokens["access_token"], json=PAYMENT)
    assert response.status_code == 403
    assert parse_challenge(response.headers["WWW-Authenticate"])["scope"] == "payments:write"


def test_missing_bad_foreign_and_expired_tokens_are_refused(flow, clock):
    response = flow.api_client.get("/api/me")
    assert response.status_code == 401
    assert "error=" not in response.headers["WWW-Authenticate"]  # RFC 6750 section 3.1

    flow.enrolled_user()
    tokens = flow.password_token()
    claims = token_claims(tokens["access_token"])
    forged = jwt.encode({"alg": "RS256", "typ": "at+jwt"}, claims, RSAKey.generate_key(2048))
    for token in ("garbage", forged):
        response = flow.api("GET", "/api/me", token)
        assert response.status_code == 401 and response.json["error"] == "invalid_token"

    clock.advance(601)
    assert flow.api("GET", "/api/me", tokens["access_token"]).json["error"] == "invalid_token"


def test_invalid_payment_requests_are_rejected(flow):
    flow.enrolled_user()
    flow.login()
    token = flow.mfa_token()["access_token"]
    for body in ({"amount": -5, "to": "bob"}, {"amount": True, "to": "bob"}, {"amount": 5}):
        assert flow.api("POST", "/api/payments", token, json=body).status_code == 400


def test_a_totp_code_works_only_once(flow):
    flow.enrolled_user()
    flow.login()
    code = flow.code()
    assert flow.post_form("/mfa", code=code, next="/").status_code == 302
    assert flow.post_form("/mfa", code=code, next="/").status_code == 401


def test_repeated_bad_codes_lock_the_account_for_a_while(flow, clock):
    flow.enrolled_user()
    flow.login()
    for _ in range(5):
        response = flow.post_form("/mfa", code=wrong_code(flow.secret()), next="/")
        assert response.status_code == 401
    assert flow.submit_mfa().status_code == 401  # right code, but locked
    clock.advance(15 * 60 + 1)
    assert flow.submit_mfa().status_code == 302
