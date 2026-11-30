"""Commission lifecycle, auth, and RBAC."""

from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient

from tests.conftest import Clock, Users, World


def test_login_and_me(client: TestClient, users: Users) -> None:
    r = client.post("/auth/login", json={"email": "lead@jackal.test", "password": "password"})
    assert r.status_code == 200
    token = r.json()["access_token"]
    me = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.json()["role"] == "lead"


def test_login_rejects_bad_password(client: TestClient, users: Users) -> None:
    r = client.post("/auth/login", json={"email": "lead@jackal.test", "password": "nope"})
    assert r.status_code == 401


def test_requires_authentication(client: TestClient) -> None:
    assert client.get("/engagements").status_code == 401


def test_signed_commission_shape(client: TestClient, users: Users, world: World) -> None:
    c = client.get(f"/commissions/{world.commission_id}", headers=users.headers("observer")).json()
    assert c["status"] == "active"
    assert c["signature_valid"] is True
    assert c["signed_by_name"] == "Lead"
    assert c["allowlist"] == [world.in_scope_id]
    assert c["valid_from"].endswith("Z")


def test_client_observer_cannot_write(client: TestClient, users: Users, world: World) -> None:
    obs = users.headers("observer")
    assert (
        client.post("/engagements", json={"name": "x", "client_name": "y"}, headers=obs).status_code
        == 403
    )
    r = client.post(
        f"/engagements/{world.engagement_id}/targets", json={"name": "Bob"}, headers=obs
    )
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == "role_forbidden"
    r = client.post(
        "/gate/check",
        json={"target_id": world.in_scope_id, "channel": "email"},
        headers=obs,
    )
    assert r.status_code == 403
    # but can read
    assert client.get(f"/engagements/{world.engagement_id}/audit", headers=obs).status_code == 200


def test_operator_cannot_sign_or_kill(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    op = users.headers("operator")
    draft = client.post(
        f"/engagements/{world.engagement_id}/commissions",
        json={
            "roe_text": "x",
            "allowlist": [world.in_scope_id],
            "channels": ["sms"],
            "valid_from": clock.now.isoformat(),
            "valid_to": (clock.now + timedelta(days=1)).isoformat(),
        },
        headers=op,
    )
    assert draft.status_code == 201
    assert client.post(f"/commissions/{draft.json()['id']}/sign", headers=op).status_code == 403
    r = client.post(
        f"/commissions/{world.commission_id}/kill-switch",
        json={"engaged": True},
        headers=op,
    )
    assert r.status_code == 403


def test_cannot_resign_active_commission(client: TestClient, users: Users, world: World) -> None:
    r = client.post(f"/commissions/{world.commission_id}/sign", headers=users.headers("lead"))
    assert r.status_code == 409


def test_allowlist_must_reference_engagement_targets(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    r = client.post(
        f"/engagements/{world.engagement_id}/commissions",
        json={
            "roe_text": "x",
            "allowlist": [4242],
            "channels": ["email"],
            "valid_from": clock.now.isoformat(),
            "valid_to": (clock.now + timedelta(days=1)).isoformat(),
        },
        headers=users.headers("lead"),
    )
    assert r.status_code == 422


def test_window_must_be_ordered(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    r = client.post(
        f"/engagements/{world.engagement_id}/commissions",
        json={
            "roe_text": "x",
            "allowlist": [world.in_scope_id],
            "channels": ["email"],
            "valid_from": clock.now.isoformat(),
            "valid_to": (clock.now - timedelta(days=1)).isoformat(),
        },
        headers=users.headers("lead"),
    )
    assert r.status_code == 422
