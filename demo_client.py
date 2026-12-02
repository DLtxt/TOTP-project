#!/usr/bin/env python3
"""Demo OAuth client: device-bound tokens and automatic step-up.

It signs you in through the browser (authorization code + PKCE, with a
loopback redirect as RFC 8252 recommends for native apps). Every token
request and API call carries a DPoP proof (RFC 9449) signed with this
device's key, so the tokens only work from this device, and the server only
issues them while device management reports the device as compliant.

It then reads your profile and makes a payment. If the API answers with an
RFC 9470 step-up challenge, the client sends you back to the authorization
server with the acr_values/max_age the API asked for, gets a new token, and
retries.

    python demo_client.py            # sign in, read profile, pay
    python demo_client.py --fresh    # force a new password-only sign-in first
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import json
import os
import re
import secrets
import threading
import time
import webbrowser
from typing import Callable

import requests
from authlib.common.security import generate_token
from authlib.integrations.base_client import OAuthError
from authlib.integrations.requests_client import OAuth2Session
from joserfc import jwt
from joserfc.jwk import ECKey

CLIENT_ID = "demo-cli"
SCOPE = "profile:read payments:write"
DEVICE_KEY_FILE = "demo-device-key.json"
TOKEN_REQUEST_HEADERS = {"Accept": "application/json",
                         "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8"}
_CHALLENGE_PARAM = re.compile(r'([A-Za-z_]+)="([^"]*)"')


class TokenRefused(Exception):
    """The authorization server wouldn't issue a token."""

    def __init__(self, error: str, description: str | None):
        super().__init__(f"{error}: {description}")
        self.error, self.description = error, description


def parse_challenge(header: str) -> dict[str, str]:
    """Return the key="value" parameters of a WWW-Authenticate header."""
    return dict(_CHALLENGE_PARAM.findall(header))


def load_device_key(path: str) -> ECKey:
    """This device's key pair, created on first use. A real app would keep it
    in the TPM or Secure Enclave, where it can't be copied off the device."""
    if os.path.exists(path):
        with open(path) as handle:
            return ECKey.import_key(json.load(handle))
    key = ECKey.generate_key("P-256")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(key.as_dict(private=True), handle)
    return key


def make_proof(key: ECKey, method: str, url: str, access_token: str | None = None) -> str:
    """A DPoP proof: a one-time JWT naming this request, signed with the
    device key, with the public key in its header (RFC 9449 section 4)."""
    claims = {
        "jti": secrets.token_urlsafe(16),
        "htm": method,
        "htu": url.split("?", 1)[0].split("#", 1)[0],
        "iat": int(time.time()),
    }
    if access_token:
        digest = hashlib.sha256(access_token.encode()).digest()
        claims["ath"] = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": key.as_dict(private=False)}
    return jwt.encode(header, claims, key)


class _CallbackHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if not self.path.startswith("/callback?"):
            self.send_error(404)
            return
        self.server.callback_path = self.path
        body = b"<p>Signed in. You can close this tab and go back to the terminal.</p>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.server.received.set()

    def log_message(self, *args):  # keep the terminal quiet
        pass


def sign_in(server: str, open_browser: Callable[[str], object], device_key: ECKey,
            **params: str) -> dict:
    """Run one authorization-code + PKCE flow and return the token response.
    The token request carries a DPoP proof, so the tokens are bound to device_key.

    Extra params (acr_values, max_age, prompt) go into the authorization request.
    """
    receiver = http.server.HTTPServer(("127.0.0.1", 0), _CallbackHandler)
    receiver.received, receiver.callback_path = threading.Event(), None
    threading.Thread(target=receiver.serve_forever, daemon=True).start()
    redirect_uri = f"http://127.0.0.1:{receiver.server_port}/callback"
    try:
        oauth = OAuth2Session(CLIENT_ID, scope=SCOPE, redirect_uri=redirect_uri,
                              code_challenge_method="S256", token_endpoint_auth_method="none")
        verifier = generate_token(64)
        url, state = oauth.create_authorization_url(f"{server}/authorize",
                                                    code_verifier=verifier, **params)
        open_browser(url)
        if not receiver.received.wait(timeout=300):
            raise SystemExit("Timed out waiting for the browser sign-in.")
        token_url = f"{server}/oauth/token"
        try:
            return oauth.fetch_token(
                token_url,
                authorization_response=f"http://127.0.0.1:{receiver.server_port}{receiver.callback_path}",
                code_verifier=verifier,
                state=state,
                headers={**TOKEN_REQUEST_HEADERS, "DPoP": make_proof(device_key, "POST", token_url)},
            )
        except OAuthError as error:
            raise TokenRefused(error.error, error.description) from None
    finally:
        receiver.shutdown()
        receiver.server_close()


class DemoClient:
    def __init__(self, server: str, device_key: ECKey,
                 open_browser: Callable[[str], object] | None = None,
                 log: Callable[[str], None] = print):
        self.server = server.rstrip("/")
        self.device_key = device_key
        self.open_browser = open_browser or webbrowser.open
        self.log = log
        self.token: dict | None = None
        self.step_ups = 0

    def sign_in(self, **params: str) -> None:
        self.token = sign_in(self.server, self.open_browser, self.device_key, **params)

    def request(self, method: str, path: str, **kwargs) -> requests.Response:
        """Call the API; on a step-up challenge, re-authenticate and retry once."""
        response = self._send(method, path, **kwargs)
        challenge = parse_challenge(response.headers.get("WWW-Authenticate", ""))
        if response.status_code == 401 and challenge.get("error") == "insufficient_user_authentication":
            self.step_ups += 1
            asked = {key: challenge[key] for key in ("acr_values", "max_age") if key in challenge}
            self.log(f"   API says: {challenge.get('error_description')} {asked}")
            self.log("   Stepping up: opening the browser for a TOTP code, then retrying...")
            self.sign_in(**asked)
            response = self._send(method, path, **kwargs)
        return response

    def _send(self, method: str, path: str, **kwargs) -> requests.Response:
        url = self.server + path
        token = self.token["access_token"]
        if self.token.get("token_type", "").lower() == "dpop":
            headers = {"Authorization": f"DPoP {token}",
                       "DPoP": make_proof(self.device_key, method, url, token)}
        else:
            headers = {"Authorization": f"Bearer {token}"}
        return requests.request(method, url, headers=headers, timeout=10, **kwargs)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Demo client for TOTP-IAM: device-bound tokens and step-up MFA.")
    parser.add_argument("--server", default="http://127.0.0.1:8000")
    parser.add_argument("--fresh", action="store_true",
                        help="ask for a new password-only sign-in (prompt=login)")
    parser.add_argument("--device-key", default=DEVICE_KEY_FILE,
                        help=f"this device's key file, created if missing (default: {DEVICE_KEY_FILE})")
    args = parser.parse_args(argv)

    key = load_device_key(args.device_key)
    client = DemoClient(args.server, key)
    print(f"Device key: {args.device_key} (thumbprint {key.thumbprint()})")
    try:
        print("1. Signing in through your browser...")
        client.sign_in(**({"prompt": "login"} if args.fresh else {}))
        profile = client.request("GET", "/api/me")
        print(f"2. GET /api/me -> {profile.status_code}")
        print(f"   {profile.json()}")
        print("3. POST /api/payments {amount: 25, to: bob}")
        payment = client.request("POST", "/api/payments", json={"amount": 25, "to": "bob"})
        print(f"   -> {payment.status_code} {payment.json()}")
    except TokenRefused as refused:
        print(f"   No token: {refused.description}")
        if refused.error == "access_denied":
            print("   For the demo, enroll this device as compliant (standing in for an MDM) with:")
            print(f"     flask --app iam device-report alice {args.device_key}")
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
