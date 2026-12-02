"""End to end over real HTTP: the demo client signs in through a scripted
browser, gets challenged by the API, steps up with a TOTP code and retries."""

import re
import threading
import webbrowser
from html import unescape
from urllib.parse import urlsplit

import pytest
import requests
from helpers import PASSWORD, make_app
from werkzeug.serving import make_server

import demo_client
from iam import lifecycle
from iam.models import db
from iam.totp import TOTP


@pytest.fixture
def server(tmp_path):
    app = make_app(tmp_path, SQLALCHEMY_DATABASE_URI=f"sqlite:///{tmp_path / 'e2e.sqlite3'}")
    with app.app_context():
        lifecycle.provision_user(username="alice", password=PASSWORD, actor="test")
        db.session.commit()
    httpd = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


class ScriptedBrowser:
    """Plays the user: signs in, reads the enrollment key, types TOTP codes."""

    def __init__(self, clock, username="alice", password=PASSWORD):
        self.clock, self.username, self.password = clock, username, password
        self.http = requests.Session()  # keeps cookies, like a real browser
        self.secret = None
        self.pages = []

    def __call__(self, url):
        response = self.http.get(url)
        for _ in range(5):
            response.raise_for_status()
            parts = urlsplit(response.url)
            self.pages.append(parts.path)
            if parts.path == "/callback":  # redirected back to the demo client
                return
            form = {"csrf_token": self._field(response, "csrf_token"),
                    "next": self._field(response, "next")}
            if parts.path == "/login":
                form.update(username=self.username, password=self.password)
            elif parts.path == "/enroll":
                key = re.search(r'<code id="secret">([A-Z2-7 ]+)</code>', response.text).group(1)
                self.secret = key.replace(" ", "")
                form["code"] = self._next_code()
            elif parts.path == "/mfa":
                form["code"] = self._next_code()
            else:
                raise AssertionError(f"unexpected page {response.url}")
            response = self.http.post(f"{parts.scheme}://{parts.netloc}{parts.path}", data=form)
        raise AssertionError(f"sign-in never finished: {self.pages}")

    @staticmethod
    def _field(response, name):
        return unescape(re.search(rf'name="{name}" value="([^"]*)"', response.text).group(1))

    def _next_code(self):
        self.clock.advance(30)  # a fresh code: each one is accepted only once
        return TOTP(self.secret).generate()


def test_demo_client_enrolls_then_steps_up_automatically(server, clock):
    browser, log = ScriptedBrowser(clock), []

    first = demo_client.DemoClient(server, open_browser=browser, log=log.append)
    first.sign_in()  # alice's first sign-in: she has to set up TOTP
    assert browser.pages == ["/login", "/enroll", "/callback"]

    client = demo_client.DemoClient(server, open_browser=browser, log=log.append)
    client.sign_in(prompt="login")  # a new, password-only sign-in
    profile = client.request("GET", "/api/me")
    assert profile.status_code == 200 and profile.json()["assurance"] == "pwd"

    payment = client.request("POST", "/api/payments", json={"amount": 25, "to": "bob"})
    assert payment.status_code == 201 and payment.json()["status"] == "approved"
    assert client.step_ups == 1
    assert browser.pages[-2:] == ["/mfa", "/callback"]
    assert any("A different authentication level is required" in line for line in log)


def test_demo_client_command_line(server, clock, monkeypatch, capsys):
    monkeypatch.setattr(webbrowser, "open", ScriptedBrowser(clock))
    demo_client.main(["--server", server])
    output = capsys.readouterr().out
    assert "GET /api/me -> 200" in output
    assert "-> 201" in output and "'status': 'approved'" in output
