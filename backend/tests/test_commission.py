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


def _draft(client: TestClient, world: World, clock: Clock, headers: dict[str, str]) -> int:
    r = client.post(
        f"/engagements/{world.engagement_id}/commissions",
        json={
            "roe_text": "x",
            "allowlist": [world.in_scope_id],
            "channels": ["sms"],
            "valid_from": clock.now.isoformat(),
            "valid_to": (clock.now + timedelta(days=1)).isoformat(),
        },
        headers=headers,
    )
    assert r.status_code == 201, r.text
    return int(r.json()["id"])


def test_four_eyes_lead_cannot_sign_own_draft(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    """A lead who drafts a commission cannot also sign it — separation of duties."""
    lead = users.headers("lead")
    cid = _draft(client, world, clock, lead)
    r = client.post(f"/commissions/{cid}/sign", headers=lead)
    assert r.status_code == 409
    assert r.json()["detail"] == "four_eyes_required"
    # Still a draft; no signature was applied.
    got = client.get(f"/commissions/{cid}", headers=lead).json()
    assert got["status"] == "draft"
    assert got["signed_by"] is None


def test_four_eyes_refusal_is_audited(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    lead = users.headers("lead")
    cid = _draft(client, world, clock, lead)
    client.post(f"/commissions/{cid}/sign", headers=lead)
    log = client.get(
        f"/engagements/{world.engagement_id}/audit", headers=users.headers("observer")
    ).json()
    refusals = [e for e in log if e["action"] == "commission.sign_refused"]
    assert refusals, "the self-sign attempt should be audited"
    assert refusals[-1]["payload"]["reason"] == "four_eyes_required"


def test_four_eyes_second_lead_can_sign(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    """Operator drafts, a lead signs — the normal two-person path succeeds."""
    cid = _draft(client, world, clock, users.headers("operator"))
    r = client.post(f"/commissions/{cid}/sign", headers=users.headers("lead"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "active"
    assert body["signature_valid"] is True
    assert body["drafted_by_name"] == "Operator"
    assert body["signed_by_name"] == "Lead"
    assert body["drafted_by"] != body["signed_by"]
