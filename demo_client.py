#!/usr/bin/env python3
"""Demo OAuth client that handles step-up challenges by itself.

It signs you in through the browser (authorization code + PKCE, with a
loopback redirect as RFC 8252 recommends for native apps), reads your
profile, then makes a payment. If the API answers with an RFC 9470 step-up
challenge, the client sends you back to the authorization server with the
acr_values/max_age the API asked for, gets a new token, and retries.

    python demo_client.py            # sign in, read profile, pay
    python demo_client.py --fresh    # force a new password-only sign-in first
"""

from __future__ import annotations

import argparse
import http.server
import re
import threading
import webbrowser
from typing import Callable

import requests
from authlib.common.security import generate_token
from authlib.integrations.requests_client import OAuth2Session

CLIENT_ID = "demo-cli"
SCOPE = "profile:read payments:write"
_CHALLENGE_PARAM = re.compile(r'([A-Za-z_]+)="([^"]*)"')


def parse_challenge(header: str) -> dict[str, str]:
    """Return the key="value" parameters of a Bearer WWW-Authenticate header."""
    return dict(_CHALLENGE_PARAM.findall(header))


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


def sign_in(server: str, open_browser: Callable[[str], object], **params: str) -> dict:
    """Run one authorization-code + PKCE flow and return the token response.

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
        return oauth.fetch_token(
            f"{server}/oauth/token",
            authorization_response=f"http://127.0.0.1:{receiver.server_port}{receiver.callback_path}",
            code_verifier=verifier,
            state=state,
        )
    finally:
        receiver.shutdown()
        receiver.server_close()


class DemoClient:
    def __init__(self, server: str, open_browser: Callable[[str], object] | None = None,
                 log: Callable[[str], None] = print):
        self.server = server.rstrip("/")
        self.open_browser = open_browser or webbrowser.open
        self.log = log
        self.token: dict | None = None
        self.step_ups = 0

    def sign_in(self, **params: str) -> None:
        self.token = sign_in(self.server, self.open_browser, **params)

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
        headers = {"Authorization": f"Bearer {self.token['access_token']}"}
        return requests.request(method, self.server + path, headers=headers, timeout=10, **kwargs)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Demo client for TOTP-IAM step-up MFA.")
    parser.add_argument("--server", default="http://127.0.0.1:8000")
    parser.add_argument("--fresh", action="store_true",
                        help="ask for a new password-only sign-in (prompt=login)")
    args = parser.parse_args(argv)

    client = DemoClient(args.server)
    print("1. Signing in through your browser...")
    client.sign_in(**({"prompt": "login"} if args.fresh else {}))
    profile = client.request("GET", "/api/me")
    print(f"2. GET /api/me -> {profile.status_code}")
    print(f"   {profile.json()}")
    print("3. POST /api/payments {amount: 25, to: bob}")
    payment = client.request("POST", "/api/payments", json={"amount": 25, "to": "bob"})
    print(f"   -> {payment.status_code} {payment.json()}")


if __name__ == "__main__":
    main()
