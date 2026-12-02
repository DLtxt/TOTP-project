"""Test helpers: the app with test settings, a frozen clock, and Flow, which
plays the user's browser, an OAuth client on the user's laptop, and the
machine clients (SCIM provisioning and device management)."""

from __future__ import annotations

import base64
import json
import secrets
import time
from urllib.parse import parse_qs, urlencode, urlsplit

from authlib.oauth2.rfc7636 import create_s256_code_challenge
from cryptography.fernet import Fernet
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import ECKey, RSAKey
from werkzeug.security import generate_password_hash

from iam import create_app, devices, lifecycle
from iam.dpop import access_token_hash
from iam.models import OAuth2Client, User, db
from iam.totp import TOTP

DAY = 24 * 60 * 60
START = 1_800_000_000  # the frozen "now" every test starts at
PASSWORD = "correct horse battery staple"
REDIRECT_URI = "http://127.0.0.1:5555/callback"
TOKEN_URL = "http://localhost/oauth/token"
SCIM_SECRET = "scim-test-secret"
MDM_SECRET = "mdm-test-secret"
PAYMENT = {"amount": 25, "to": "bob"}
USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
MFA_SCHEMA = "urn:totp-iam:params:scim:schemas:extension:mfa:2.0:User"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
# A device that passes the default device policy.
COMPLIANT = {"platform": "macos", "os_version": "26.1", "disk_encrypted": True,
             "screen_lock": True, "jailbroken": False}

SIGNING_KEY = RSAKey.generate_key(2048)  # generated once: it's slow
SIGNING_KEY_PEM = SIGNING_KEY.as_pem(private=True).decode()
_SCIM_SECRET_HASH = generate_password_hash(SCIM_SECRET)
_MDM_SECRET_HASH = generate_password_hash(MDM_SECRET)


class Clock:
    """Stands in for time.time(); tests move it forward explicitly."""

    def __init__(self, start: float):
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _machine_client(client_id: str, secret_hash: str, scope: str) -> OAuth2Client:
    client = OAuth2Client(client_id=client_id, client_secret=secret_hash)
    client.set_client_metadata({
        "grant_types": ["client_credentials"],
        "response_types": [],
        "scope": scope,
        "token_endpoint_auth_method": "client_secret_basic",
    })
    return client


def make_app(instance_path, **overrides):
    config = {
        "TESTING": True,
        "ISSUER": "http://localhost",
        "API_AUDIENCE": "http://localhost",
        "SQLALCHEMY_DATABASE_URI": "sqlite://",
        "SECRET_KEY": "test-secret-key",
        "TOTP_ENCRYPTION_KEY": Fernet.generate_key().decode(),
        "JWT_PRIVATE_KEY": SIGNING_KEY_PEM,
        "MFA_ENROLLMENT_GRACE": 7 * DAY,
        "DORMANT_AFTER": 90 * DAY,
        "STEP_UP_MAX_AGE": 300,
        "DEVICE_COMPLIANCE_REQUIRED": True,
        "DEVICE_REPORT_MAX_AGE": 7 * DAY,
        **overrides,
    }
    app = create_app(config, instance_path=str(instance_path))
    with app.app_context():
        demo = OAuth2Client(client_id="demo-cli")
        demo.set_client_metadata({
            "redirect_uris": ["http://127.0.0.1/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": "profile:read payments:write",
            "token_endpoint_auth_method": "none",
        })
        db.session.add_all([
            demo,
            _machine_client("hr", _SCIM_SECRET_HASH, "scim:provision"),
            _machine_client("mdm", _MDM_SECRET_HASH, "devices:manage"),
        ])
        db.session.commit()
    return app


def token_claims(access_token: str) -> dict:
    return jwt.decode(access_token, SIGNING_KEY, algorithms=["RS256"]).claims


def location_path(response) -> str:
    return urlsplit(response.headers["Location"]).path


def location_query(response) -> dict:
    return {key: values[0] for key, values in parse_qs(urlsplit(response.headers["Location"]).query).items()}


def wrong_code(secret: str) -> str:
    """A 6-digit code that isn't valid at any time step near now."""
    totp = TOTP(secret)
    valid = {totp.generate(time.time() + step * 30) for step in range(-2, 4)}
    return next(code for code in (f"{n:06d}" for n in range(1_000_000)) if code not in valid)


def make_proof(key: ECKey, method: str = "POST", url: str = TOKEN_URL,
               access_token: str | None = None, *, header: dict | None = None,
               signer: ECKey | None = None, **claims) -> str:
    """A DPoP proof from the device holding `key`. `header` and `claims`
    override the defaults (a None value leaves that member out); `signer`
    signs it with a different key than the one named in the header."""
    head = {"typ": "dpop+jwt", "alg": "ES256", "jwk": key.as_dict(private=False), **(header or {})}
    body = {"jti": secrets.token_urlsafe(12), "htm": method, "htu": url, "iat": int(time.time())}
    if access_token is not None:
        body["ath"] = access_token_hash(access_token)
    body.update(claims)
    return jwt.encode({k: v for k, v in head.items() if v is not None},
                      {k: v for k, v in body.items() if v is not None}, signer or key)


class Flow:
    def __init__(self, app, clock):
        self.app, self.clock = app, clock
        self.browser = app.test_client()  # keeps the sign-in cookie, like a browser
        self.api_client = app.test_client()  # what an OAuth client sends: no cookies
        self.verifier = "test-code-verifier-" + "x" * 40
        self.username = "alice"  # who signed in last; the OAuth client runs on their laptop
        self.device_keys: dict[str, ECKey] = {}

    # Accounts -------------------------------------------------------------
    def provision(self, username="alice", password=PASSWORD) -> str:
        with self.app.app_context():
            user = lifecycle.provision_user(username=username, password=password, actor="test")
            db.session.commit()
            return user.id

    def secret(self, username="alice") -> str:
        with self.app.app_context():
            return User.find_by_username(username).totp_secret()

    def code(self, username="alice") -> str:
        """The code after the next 30-second step (an already-used one is refused)."""
        self.clock.advance(30)
        return TOTP(self.secret(username)).generate()

    def enrolled_user(self, username="alice") -> str:
        user_id = self.provision(username)
        assert location_path(self.login(username)) == "/enroll"
        assert self.enroll(username).status_code == 302
        self.logout()
        return user_id

    # Devices ----------------------------------------------------------------
    def add_device(self, key: ECKey, username=None, name=None, **changes) -> str:
        """Device management enrolls `key` for the user. Returns the device id."""
        username = username or self.username
        with self.app.app_context():
            device = devices.enroll_device(
                owner=User.find_by_username(username), public_jwk=key.as_dict(private=False),
                posture={**COMPLIANT, **changes}, actor="test", name=name or f"{username}'s laptop")
            db.session.commit()
            return device.id

    def device_key(self, username=None) -> ECKey:
        """The user's laptop key, enrolled as a compliant device on first use."""
        username = username or self.username
        if username not in self.device_keys:
            key = ECKey.generate_key("P-256")
            self.add_device(key, username)
            self.device_keys[username] = key
        return self.device_keys[username]

    def report(self, username=None, **changes) -> None:
        """Device management reports the laptop's state: compliant except for `changes`."""
        jkt = self.device_key(username).thumbprint()
        with self.app.app_context():
            devices.report_posture(devices.find(jkt), {**COMPLIANT, **changes}, actor="test")
            db.session.commit()

    # Browser ----------------------------------------------------------------
    def csrf(self) -> str:
        with self.browser.session_transaction() as session:
            return session.setdefault("csrf", "test-csrf-token")

    def post_form(self, path, **data):
        return self.browser.post(path, data={"csrf_token": self.csrf(), **data})

    def login(self, username="alice", password=PASSWORD, next="/"):
        self.username = username
        return self.post_form("/login", username=username, password=password, next=next)

    def enroll(self, username="alice"):
        return self.post_form("/enroll", code=self.code(username), next="/")

    def submit_mfa(self, username="alice", next="/"):
        return self.post_form("/mfa", code=self.code(username), next=next)

    def logout(self):
        return self.post_form("/logout")

    # OAuth client -------------------------------------------------------------
    def authorize(self, scope="profile:read payments:write", **extra):
        params = {
            "response_type": "code",
            "client_id": "demo-cli",
            "redirect_uri": REDIRECT_URI,
            "scope": scope,
            "state": "state-123",
            "code_challenge": create_s256_code_challenge(self.verifier),
            "code_challenge_method": "S256",
            **extra,
        }
        query = urlencode({key: value for key, value in params.items() if value is not None})
        return self.browser.get(f"/authorize?{query}")

    @staticmethod
    def code_from(response) -> str:
        assert response.status_code == 302, response.get_data(as_text=True)
        assert response.headers["Location"].startswith(REDIRECT_URI + "?")
        query = location_query(response)
        assert query["state"] == "state-123", query
        return query["code"]

    def exchange(self, code, verifier=None, *, key=None, proof=None, dpop=True):
        """Redeem a code from the laptop, with a DPoP proof unless dpop=False."""
        if proof is None:
            proof = make_proof(key or self.device_key())
        headers = {"DPoP": proof} if dpop else {}
        return self.api_client.post("/oauth/token", headers=headers, data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": "demo-cli",
            "code_verifier": verifier or self.verifier,
        })

    def get_tokens(self, scope="profile:read payments:write", **extra) -> dict:
        response = self.exchange(self.code_from(self.authorize(scope, **extra)))
        assert response.status_code == 200, response.json
        return response.json

    def password_token(self, username="alice") -> dict:
        """Sign in with only a password, then get tokens (acr "pwd")."""
        assert self.login(username).status_code == 302
        return self.get_tokens()

    def mfa_token(self, username="alice") -> dict:
        """Get tokens after a TOTP check. The browser must be signed in."""
        self.username = username
        response = self.authorize(acr_values="mfa", max_age="300")
        if response.status_code == 302 and location_path(response) == "/mfa":
            next_url = location_query(response)["next"]
            assert self.submit_mfa(username, next=next_url).status_code == 302
            response = self.browser.get(next_url)
        token = self.exchange(self.code_from(response))
        assert token.status_code == 200, token.json
        return token.json

    def refresh(self, refresh_token, *, key=None):
        return self.api_client.post("/oauth/token", headers={"DPoP": make_proof(key or self.device_key())},
                                    data={"grant_type": "refresh_token", "refresh_token": refresh_token,
                                          "client_id": "demo-cli"})

    def client_credentials(self, scope, secret=SCIM_SECRET, client_id="hr"):
        basic = base64.b64encode(f"{client_id}:{secret}".encode()).decode()
        return self.api_client.post("/oauth/token", headers={"Authorization": f"Basic {basic}"},
                                    data={"grant_type": "client_credentials", "scope": scope})

    def api(self, method, path, token, **kwargs):
        """Call an API as the OAuth client does: a DPoP-bound token goes with a
        proof from its device key, any other token as a Bearer token."""
        key = self._key_bound_to(token)
        if key is None:
            headers = {"Authorization": f"Bearer {token}"}
        else:
            headers = {"Authorization": f"DPoP {token}",
                       "DPoP": make_proof(key, method, "http://localhost" + path, token)}
        return self.api_client.open(path, method=method, headers=headers, **kwargs)

    def _key_bound_to(self, token):
        try:
            jkt = token_claims(token).get("cnf", {}).get("jkt")
        except (JoseError, ValueError):
            return None
        return next((key for key in self.device_keys.values() if key.thumbprint() == jkt), None)

    def scim(self, method, path, body=None, **query):
        token = self.client_credentials("scim:provision").json["access_token"]
        kwargs = {"query_string": query} if query else {}
        if body is not None:
            kwargs.update(data=json.dumps(body), content_type="application/scim+json")
        return self.api(method, "/scim/v2" + path, token, **kwargs)

    def mdm(self, method, path="", body=None, **query):
        """Call the device management API as the MDM does."""
        token = self.client_credentials("devices:manage", MDM_SECRET, "mdm").json["access_token"]
        kwargs = {"query_string": query} if query else {}
        if body is not None:
            kwargs["json"] = body
        return self.api(method, "/api/devices" + path, token, **kwargs)
