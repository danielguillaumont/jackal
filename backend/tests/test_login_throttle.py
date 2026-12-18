"""Login throttle: credential-stuffing / login-DoS resistance (SECURITY_REVIEW §1.5)."""

from __future__ import annotations

from dataclasses import replace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.engine import Engine
from sqlmodel import Session, select

from app.core.config import Settings
from app.core.oidc import ReplayCache
from app.core.ratelimit import LoginThrottle
from app.models.auth_state import LoginThrottleState, SsoReplay
from tests.conftest import Users


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


SETTINGS = replace(
    Settings(), login_max_failures=3, login_window_seconds=100, login_lockout_seconds=60
)


@pytest.fixture
def _throttle(session: Session):  # type: ignore[no-untyped-def]
    def make() -> tuple[LoginThrottle, FakeClock]:
        clk = FakeClock()
        return LoginThrottle(SETTINGS, session, now_fn=clk), clk

    return make


def test_locks_after_max_failures(_throttle) -> None:  # type: ignore[no-untyped-def]
    t, _ = _throttle()
    assert t.record_failure("a@x") == 0
    assert t.record_failure("a@x") == 0
    assert t.record_failure("a@x") == 60  # third trips the lockout
    assert t.retry_after("a@x") == 60


def test_success_clears_failures(_throttle) -> None:  # type: ignore[no-untyped-def]
    t, _ = _throttle()
    t.record_failure("a@x")
    t.record_failure("a@x")
    t.record_success("a@x")
    assert t.record_failure("a@x") == 0  # counter reset


def test_failures_expire_after_window(_throttle) -> None:  # type: ignore[no-untyped-def]
    t, clk = _throttle()
    t.record_failure("a@x")
    t.record_failure("a@x")
    clk.t += 101  # window passes
    assert t.record_failure("a@x") == 0  # old failures pruned, not yet at the limit


def test_lockout_expires(_throttle) -> None:  # type: ignore[no-untyped-def]
    t, clk = _throttle()
    for _ in range(3):
        t.record_failure("a@x")
    assert t.retry_after("a@x") == 60
    clk.t += 61
    assert t.retry_after("a@x") == 0


def test_throttle_is_per_identity(_throttle) -> None:  # type: ignore[no-untyped-def]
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


def test_throttle_state_is_shared_between_replicas(engine: Engine) -> None:
    """Two replicas = two processes, each with its own session: failures add up across them."""
    clk = FakeClock()
    with Session(engine) as a, Session(engine) as b:
        one = LoginThrottle(SETTINGS, a, now_fn=clk)
        two = LoginThrottle(SETTINGS, b, now_fn=clk)
        assert one.record_failure("a@x") == 0
        assert two.record_failure("a@x") == 0
        assert one.record_failure("A@X ") == 60  # same identity, normalised
        assert two.retry_after("a@x") == 60
        two.record_success("a@x")
        assert one.retry_after("a@x") == 0


def test_throttle_stores_no_email_address(_throttle, session: Session) -> None:  # type: ignore[no-untyped-def]
    t, _ = _throttle()
    t.record_failure("operator@jackal.test")
    keys = [row.key for row in session.exec(select(LoginThrottleState))]
    assert len(keys) == 1 and "@" not in keys[0] and len(keys[0]) == 64


def test_stale_throttle_rows_are_pruned(_throttle, session: Session) -> None:  # type: ignore[no-untyped-def]
    t, clk = _throttle()
    t.record_failure("old@x")
    clk.t += 1000
    t.record_failure("new@x")
    assert len(list(session.exec(select(LoginThrottleState)))) == 1


def test_sso_replay_is_refused_on_every_replica(engine: Engine) -> None:
    clk = FakeClock()
    with Session(engine) as a, Session(engine) as b:
        assert ReplayCache(a, now_fn=clk).claim("iss|sub|nonce", until=1300.0)
        assert not ReplayCache(b, now_fn=clk).claim("iss|sub|nonce", until=1300.0)
        assert ReplayCache(b, now_fn=clk).claim("iss|sub|other", until=1300.0)
        clk.t = 1301.0  # once the token is too old to verify, its entry is cleared
        assert ReplayCache(a, now_fn=clk).claim("iss|sub|nonce", until=1600.0)
        stored = {r.key for r in a.exec(select(SsoReplay))}
        assert all("nonce" not in k and len(k) == 64 for k in stored)
