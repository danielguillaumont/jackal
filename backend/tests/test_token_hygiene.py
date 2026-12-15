"""Token revocation and account disable (SECURITY_REVIEW §1.4)."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlmodel import Session

from app.core.security import create_access_token, decode_access_token
from tests.conftest import Users


def test_token_carries_ver_and_jti() -> None:
    claims = decode_access_token(create_access_token(1, "operator", 0))
    assert claims["ver"] == 0 and "jti" in claims and claims["sub"] == "1"


def test_logout_revokes_the_token(client: TestClient, users: Users) -> None:
    h = users.headers("operator")
    assert client.get("/auth/me", headers=h).status_code == 200
    assert client.post("/auth/logout", headers=h).json() == {"revoked": True}
    # The same token no longer works: its ver is now behind the user's token_version.
    r = client.get("/auth/me", headers=h)
    assert r.status_code == 401


def test_stale_version_token_is_rejected(client: TestClient, users: Users) -> None:
    assert users.operator.id is not None
    stale = {"Authorization": f"Bearer {create_access_token(users.operator.id, 'operator', 99)}"}
    assert client.get("/auth/me", headers=stale).status_code == 401


def test_lead_can_disable_account_and_it_revokes_tokens(client: TestClient, users: Users) -> None:
    op_headers = users.headers("operator")
    assert client.get("/auth/me", headers=op_headers).status_code == 200
    assert users.operator.id is not None
    r = client.post(
        f"/auth/users/{users.operator.id}/account-state",
        json={"active": False},
        headers=users.headers("lead"),
    )
    assert r.status_code == 200 and r.json()["is_active"] is False
    # The disabled operator's existing token is dead (token_version bumped) ...
    assert client.get("/auth/me", headers=op_headers).status_code == 401


def test_disabled_account_cannot_log_in(client: TestClient, users: Users, session: Session) -> None:
    assert users.operator.id is not None
    client.post(
        f"/auth/users/{users.operator.id}/account-state",
        json={"active": False},
        headers=users.headers("lead"),
    )
    # A fresh login is refused with account_disabled, not a token.
    r = client.post("/auth/login", json={"email": "operator@jackal.test", "password": "password"})
    assert r.status_code == 403 and r.json()["detail"] == "account_disabled"


def test_reenable_restores_login(client: TestClient, users: Users) -> None:
    assert users.operator.id is not None
    lead = users.headers("lead")
    client.post(
        f"/auth/users/{users.operator.id}/account-state", json={"active": False}, headers=lead
    )
    client.post(
        f"/auth/users/{users.operator.id}/account-state", json={"active": True}, headers=lead
    )
    r = client.post("/auth/login", json={"email": "operator@jackal.test", "password": "password"})
    assert r.status_code == 200


def test_account_state_is_lead_only(client: TestClient, users: Users) -> None:
    assert users.operator.id is not None
    r = client.post(
        f"/auth/users/{users.operator.id}/account-state",
        json={"active": False},
        headers=users.headers("operator"),
    )
    assert r.status_code == 403
