"""OAuth 2.0 server: authorization code + PKCE, JWT access tokens, refresh,
revocation, client credentials, and the sign-in form's defenses."""

import time

from helpers import PASSWORD, REDIRECT_URI, location_path, location_query, token_claims
from joserfc import jwt
from joserfc.jwk import KeySet

from iam.models import Token
from iam.tokens import token_hash
from iam.views import BAD_LOGIN


def test_metadata_advertises_endpoints_and_s256_only(flow):
    meta = flow.api_client.get("/.well-known/oauth-authorization-server").json
    assert meta["issuer"] == "http://localhost"
    assert meta["token_endpoint"] == "http://localhost/oauth/token"
    assert meta["code_challenge_methods_supported"] == ["S256"]
    assert meta["dpop_signing_alg_values_supported"] == ["ES256"]


def test_code_flow_issues_a_signed_jwt_with_sign_in_details(flow):
    user_id = flow.enrolled_user()
    tokens = flow.password_token()
    keys = KeySet.import_key_set(flow.api_client.get("/.well-known/jwks.json").json)
    token = jwt.decode(tokens["access_token"], keys, algorithms=["RS256"])
    claims = token.claims
    assert token.header["typ"] == "at+jwt"
    assert claims["iss"] == claims["aud"] == "http://localhost"
    assert (claims["sub"], claims["client_id"]) == (user_id, "demo-cli")
    assert claims["scope"] == "profile:read payments:write"
    assert (claims["acr"], claims["amr"]) == ("pwd", ["pwd"])
    assert claims["auth_time"] == int(time.time())
    assert claims["exp"] - claims["iat"] == 600
    assert tokens["refresh_token"]


def test_tokens_are_stored_only_as_hashes(flow, app):
    flow.enrolled_user()
    tokens = flow.password_token()
    with app.app_context():
        record = Token.query.filter(Token.user_id.is_not(None)).one()
        assert record.access_token == token_hash(tokens["access_token"])
        assert record.refresh_token == token_hash(tokens["refresh_token"])


def test_signed_out_browser_is_sent_to_sign_in(flow):
    flow.enrolled_user()
    response = flow.authorize()
    assert location_path(response) == "/login"
    assert location_query(response)["next"].startswith("/authorize?")


def test_pkce_with_s256_is_required(flow):
    flow.enrolled_user()
    flow.login()
    for extra in ({"code_challenge": None, "code_challenge_method": None},
                  {"code_challenge_method": "plain", "code_challenge": flow.verifier}):
        response = flow.authorize(**extra)
        assert response.headers["Location"].startswith(REDIRECT_URI)
        assert location_query(response)["error"] == "invalid_request"


def test_wrong_code_verifier_is_rejected(flow):
    flow.enrolled_user()
    flow.login()
    response = flow.exchange(flow.code_from(flow.authorize()), verifier="y" * 50)
    assert response.status_code == 400 and response.json["error"] == "invalid_grant"


def test_authorization_code_works_once(flow):
    flow.enrolled_user()
    flow.login()
    code = flow.code_from(flow.authorize())
    assert flow.exchange(code).status_code == 200
    assert flow.exchange(code).json["error"] == "invalid_grant"


def test_authorization_code_expires_after_a_minute(flow, clock):
    flow.enrolled_user()
    flow.login()
    code = flow.code_from(flow.authorize())
    clock.advance(61)
    assert flow.exchange(code).json["error"] == "invalid_grant"


def test_loopback_redirect_accepts_any_port_but_nothing_else(flow):
    flow.enrolled_user()
    flow.login()
    response = flow.authorize(redirect_uri="http://127.0.0.1:61234/callback")
    assert response.headers["Location"].startswith("http://127.0.0.1:61234/callback?code=")
    for uri in ("http://evil.example/callback", "http://127.0.0.1:61234/elsewhere",
                "http://localhost:61234/callback"):
        response = flow.authorize(redirect_uri=uri)
        assert response.status_code == 400  # error page; never redirected to the bad URI
        assert "Location" not in response.headers


def test_client_only_gets_scopes_it_is_registered_for(flow):
    flow.enrolled_user()
    flow.login()
    assert flow.get_tokens(scope="profile:read scim:provision")["scope"] == "profile:read"


def test_refresh_rotates_and_keeps_the_original_sign_in(flow, clock):
    flow.enrolled_user()
    first = flow.password_token()
    clock.advance(120)
    response = flow.refresh(first["refresh_token"])
    assert response.status_code == 200
    second = response.json
    assert second["refresh_token"] != first["refresh_token"]
    old, new = token_claims(first["access_token"]), token_claims(second["access_token"])
    assert (new["acr"], new["auth_time"]) == (old["acr"], old["auth_time"])
    assert new["iat"] == old["iat"] + 120
    assert flow.refresh(first["refresh_token"]).json["error"] == "invalid_grant"  # used up


def test_revoking_a_refresh_token_also_kills_its_access_token(flow):
    flow.enrolled_user()
    tokens = flow.password_token()
    response = flow.api_client.post("/oauth/revoke", data={
        "token": tokens["refresh_token"], "token_type_hint": "refresh_token", "client_id": "demo-cli"})
    assert response.status_code == 200
    assert flow.refresh(tokens["refresh_token"]).status_code == 400
    assert flow.api("GET", "/api/me", tokens["access_token"]).status_code == 401


def test_client_credentials_are_limited_to_registered_scopes(flow):
    response = flow.client_credentials("scim:provision")
    assert response.status_code == 200 and response.json["scope"] == "scim:provision"
    assert "refresh_token" not in response.json
    assert token_claims(response.json["access_token"])["sub"] == "hr"
    for scope in ("payments:write", "scim:provision payments:write", ""):
        assert flow.client_credentials(scope).json["error"] == "invalid_scope"
    assert flow.client_credentials("scim:provision", secret="wrong").json["error"] == "invalid_client"


def test_sign_in_never_redirects_off_site(flow):
    flow.enrolled_user()
    for target in ("//evil.example/x", "https://evil.example/x", "/\\evil.example"):
        assert flow.login(next=target).headers["Location"] == "/"
        flow.logout()


def test_forms_need_the_csrf_token(flow):
    flow.provision()
    response = flow.browser.post("/login", data={"username": "alice", "password": PASSWORD})
    assert response.status_code == 400


def test_unknown_user_and_wrong_password_look_the_same(flow):
    flow.enrolled_user()
    unknown, wrong = flow.login(username="nobody"), flow.login(password="wrong")
    assert unknown.status_code == wrong.status_code == 401
    assert BAD_LOGIN in unknown.get_data(as_text=True)
    assert BAD_LOGIN in wrong.get_data(as_text=True)


def test_repeated_bad_passwords_lock_the_account_for_a_while(flow, clock):
    flow.enrolled_user()
    for _ in range(5):
        assert flow.login(password="wrong").status_code == 401
    assert flow.login().status_code == 401  # right password, but locked
    clock.advance(15 * 60 + 1)
    assert flow.login().status_code == 302
