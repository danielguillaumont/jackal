"""Login throttle: credential-stuffing / login-DoS resistance (SECURITY_REVIEW §1.5)."""

from __future__ import annotations

from dataclasses import replace

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.ratelimit import LoginThrottle
from tests.conftest import Users


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def _throttle(**over: object) -> tuple[LoginThrottle, FakeClock]:
    s = replace(
        Settings(), login_max_failures=3, login_window_seconds=100, login_lockout_seconds=60
    )
    s = replace(s, **over)  # type: ignore[arg-type]
    clk = FakeClock()
    return LoginThrottle(s, now_fn=clk), clk


def test_locks_after_max_failures() -> None:
    t, _ = _throttle()
    assert t.record_failure("a@x") == 0
    assert t.record_failure("a@x") == 0
    assert t.record_failure("a@x") == 60  # third trips the lockout
    assert t.retry_after("a@x") == 60


def test_success_clears_failures() -> None:
    t, _ = _throttle()
    t.record_failure("a@x")
    t.record_failure("a@x")
    t.record_success("a@x")
    assert t.record_failure("a@x") == 0  # counter reset


def test_failures_expire_after_window() -> None:
    t, clk = _throttle()
    t.record_failure("a@x")
    t.record_failure("a@x")
    clk.t += 101  # window passes
    assert t.record_failure("a@x") == 0  # old failures pruned, not yet at the limit


def test_lockout_expires() -> None:
    t, clk = _throttle()
    for _ in range(3):
        t.record_failure("a@x")
    assert t.retry_after("a@x") == 60
    clk.t += 61
    assert t.retry_after("a@x") == 0


def test_throttle_is_per_identity() -> None:
    t, _ = _throttle()
    for _ in range(3):
        t.record_failure("a@x")
    assert t.retry_after("a@x") == 60
    assert t.retry_after("b@x") == 0  # a different identity is unaffected


def test_login_endpoint_locks_out_after_repeated_failures(client: TestClient, users: Users) -> None:
    # The default throttle allows 10 failures; exhaust them, then expect 429.
    for _ in range(10):
        r = client.post("/auth/login", json={"email": "operator@jackal.test", "password": "nope"})
        assert r.status_code == 401
    r = client.post("/auth/login", json={"email": "operator@jackal.test", "password": "nope"})
    assert r.status_code == 429
    assert r.json()["detail"]["reason"] == "too_many_attempts"
    assert "Retry-After" in r.headers
    # Even the correct password is refused while locked out.
    assert (
        client.post(
            "/auth/login", json={"email": "operator@jackal.test", "password": "password"}
        ).status_code
        == 429
    )


def test_login_success_is_not_throttled(client: TestClient, users: Users) -> None:
    for _ in range(20):
        r = client.post(
            "/auth/login", json={"email": "operator@jackal.test", "password": "password"}
        )
        assert r.status_code == 200
