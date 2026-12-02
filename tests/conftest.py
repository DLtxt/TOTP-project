import time

import pytest
from helpers import START, Clock, Flow, make_app


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    """Freeze time.time() so TOTP codes, deadlines and expiry are deterministic."""
    frozen = Clock(START)
    monkeypatch.setattr(time, "time", frozen)
    return frozen


@pytest.fixture
def app(tmp_path):
    return make_app(tmp_path)


@pytest.fixture
def flow(app, clock):
    return Flow(app, clock)
