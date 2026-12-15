"""Step-up authentication: destructive actions require a freshly issued token.

A stolen long-lived bearer token must not be able to revoke a commission or disable an account;
the operator has to re-authenticate (the token's iat must be recent). The emergency kill switch is
deliberately NOT gated, so halting an operation is always instant.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import jwt
from fastapi.testclient import TestClient

from app.core.config import get_settings
from tests.conftest import Users, World


def _stale_token(user_id: int, role: str, minutes_old: int = 30) -> dict[str, str]:
    s = get_settings()
    now = datetime.now(UTC)
    claims = {
        "sub": str(user_id),
        "role": role,
        "ver": 0,
        "jti": uuid.uuid4().hex,
        "iat": now - timedelta(minutes=minutes_old),
        "exp": now + timedelta(minutes=s.jwt_ttl_minutes),
    }
    tok = jwt.encode(claims, s.jwt_secret, algorithm=s.jwt_algorithm)
    return {"Authorization": f"Bearer {tok}"}


def test_revoke_with_fresh_token_succeeds(client: TestClient, users: Users, world: World) -> None:
    r = client.post(f"/commissions/{world.commission_id}/revoke", headers=users.headers("lead"))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "revoked"


def test_revoke_with_stale_token_requires_step_up(
    client: TestClient, users: Users, world: World
) -> None:
    assert users.lead.id is not None
    stale = _stale_token(users.lead.id, "lead")
    r = client.post(f"/commissions/{world.commission_id}/revoke", headers=stale)
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == "step_up_required"
    # The commission was not revoked.
    got = client.get(f"/commissions/{world.commission_id}", headers=users.headers("lead")).json()
    assert got["status"] == "active"


def test_account_disable_with_stale_token_requires_step_up(
    client: TestClient, users: Users, world: World
) -> None:
    assert users.lead.id is not None and users.operator.id is not None
    stale = _stale_token(users.lead.id, "lead")
    r = client.post(
        f"/auth/users/{users.operator.id}/account-state", json={"active": False}, headers=stale
    )
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == "step_up_required"


def test_kill_switch_is_not_blocked_by_stale_token(
    client: TestClient, users: Users, world: World
) -> None:
    """The emergency stop must stay instant even with an old session token."""
    assert users.lead.id is not None
    stale = _stale_token(users.lead.id, "lead")
    r = client.post(
        f"/commissions/{world.commission_id}/kill-switch", json={"engaged": True}, headers=stale
    )
    assert r.status_code == 200, r.text
    assert r.json()["kill_switch_engaged"] is True


def test_re_login_refreshes_the_token_for_step_up(
    client: TestClient, users: Users, world: World
) -> None:
    """After re-authenticating via the one credential route, revoke succeeds."""
    login = client.post(
        "/auth/login", json={"email": users.lead.email, "password": "password"}
    ).json()
    fresh = {"Authorization": f"Bearer {login['access_token']}"}
    r = client.post(f"/commissions/{world.commission_id}/revoke", headers=fresh)
    assert r.status_code == 200, r.text
