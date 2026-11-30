"""The authorization gate: one pass case and each of the five refusal reasons (CLAUDE.md §7)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import Clock, Users, World, build_world


def probe(client: TestClient, users: Users, target_id: int, channel: str = "email"):  # type: ignore[no-untyped-def]
    return client.post(
        "/gate/check",
        json={"target_id": target_id, "channel": channel},
        headers=users.headers("operator"),
    )


def last_audit(client: TestClient, users: Users, engagement_id: int) -> dict:
    return client.get(f"/engagements/{engagement_id}/audit", headers=users.headers("lead")).json()[
        0
    ]


def test_in_scope_passes_and_is_audited(client: TestClient, users: Users, world: World) -> None:
    r = probe(client, users, world.in_scope_id)
    assert r.status_code == 200, r.text
    assert r.json()["allowed"] is True
    ev = last_audit(client, users, world.engagement_id)
    assert ev["action"] == "gate.probe"
    assert ev["payload"]["commission_id"] == world.commission_id


def assert_refused(r, reason: str) -> None:  # type: ignore[no-untyped-def]
    assert r.status_code == 403, r.text
    detail = r.json()["detail"]
    assert detail["reason"] == reason
    assert detail["message"]
    assert detail["audit_event_id"] is not None


def test_refuses_without_signed_commission(client: TestClient, users: Users, clock: Clock) -> None:
    w = build_world(client, users, clock, sign=False)
    assert_refused(probe(client, users, w.in_scope_id), "no_active_commission")


def test_refuses_revoked_commission(client: TestClient, users: Users, world: World) -> None:
    client.post(f"/commissions/{world.commission_id}/revoke", headers=users.headers("lead"))
    assert_refused(probe(client, users, world.in_scope_id), "no_active_commission")


def test_refuses_out_of_scope_target(client: TestClient, users: Users, world: World) -> None:
    r = probe(client, users, world.out_of_scope_id)
    assert_refused(r, "out_of_scope_target")


def test_refuses_unauthorized_channel(client: TestClient, users: Users, world: World) -> None:
    assert_refused(probe(client, users, world.in_scope_id, "voice"), "channel_not_authorized")


def test_refuses_outside_window(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    clock.advance(days=8)
    assert_refused(probe(client, users, world.in_scope_id), "window_expired")


def test_refuses_before_window(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    clock.advance(hours=-2)
    assert_refused(probe(client, users, world.in_scope_id), "window_expired")


def test_refuses_when_kill_switch_engaged(client: TestClient, users: Users, world: World) -> None:
    r = client.post(
        f"/commissions/{world.commission_id}/kill-switch",
        json={"engaged": True},
        headers=users.headers("lead"),
    )
    assert r.status_code == 200
    assert_refused(probe(client, users, world.in_scope_id), "kill_switch")

    client.post(
        f"/commissions/{world.commission_id}/kill-switch",
        json={"engaged": False},
        headers=users.headers("lead"),
    )
    assert probe(client, users, world.in_scope_id).status_code == 200


def test_refusal_is_written_to_audit_chain(client: TestClient, users: Users, world: World) -> None:
    probe(client, users, world.out_of_scope_id)
    ev = last_audit(client, users, world.engagement_id)
    assert ev["action"] == "gate.refused"
    assert ev["payload"]["reason"] == "out_of_scope_target"
    assert ev["payload"]["requested_action"] == "gate.probe"


def test_refuses_when_engagement_closed(client: TestClient, users: Users, world: World) -> None:
    client.post(f"/engagements/{world.engagement_id}/close", headers=users.headers("lead"))
    assert_refused(probe(client, users, world.in_scope_id), "no_active_commission")


def test_tampered_commission_signature_is_not_active(
    client: TestClient, users: Users, world: World, session  # type: ignore[no-untyped-def]
) -> None:
    from app.models.engagement import Commission

    c = session.get(Commission, world.commission_id)
    c.allowlist_json = [
        world.in_scope_id,
        world.out_of_scope_id,
    ]  # widen scope after signing
    session.add(c)
    session.commit()

    assert_refused(probe(client, users, world.out_of_scope_id), "no_active_commission")
    got = client.get(f"/commissions/{world.commission_id}", headers=users.headers("lead")).json()
    assert got["signature_valid"] is False


def test_unknown_target_is_404(client: TestClient, users: Users, world: World) -> None:
    assert probe(client, users, 9999).status_code == 404
