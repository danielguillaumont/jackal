"""Per-engagement entitlement: the cross-engagement IDOR is closed (SECURITY_REVIEW §2)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import Clock, Users, World, build_world


def _make_foreign_engagement(client: TestClient, users: Users) -> tuple[int, int]:
    """An engagement created by the lead that `operator`/`observer` are NOT members of."""
    lead = users.headers("lead")
    e = client.post(
        "/engagements", json={"name": "Op Foreign", "client_name": "Other Client"}, headers=lead
    ).json()
    t = client.post(
        f"/engagements/{e['id']}/targets",
        json={"name": "Foreign Person", "org": "Other Client"},
        headers=lead,
    ).json()
    return e["id"], t["id"]


def test_creator_is_auto_enrolled(client: TestClient, users: Users) -> None:
    eid, _ = _make_foreign_engagement(client, users)
    members = client.get(f"/engagements/{eid}/members", headers=users.headers("lead")).json()
    assert [m["email"] for m in members] == ["lead@jackal.test"]


def test_non_member_cannot_read_engagement_resources(
    client: TestClient, users: Users, world: World
) -> None:
    eid, tid = _make_foreign_engagement(client, users)
    op = users.headers("operator")
    # A member of `world` but not of the foreign engagement is refused on every resource type.
    for method, path in [
        ("get", f"/engagements/{eid}"),
        ("get", f"/engagements/{eid}/targets"),
        ("get", f"/engagements/{eid}/commissions"),
        ("get", f"/engagements/{eid}/audit"),
        ("get", f"/engagements/{eid}/audit/verify"),
        ("get", f"/engagements/{eid}/personas"),
        ("get", f"/norman/engagements/{eid}/campaigns"),
        ("get", f"/bianca/engagements/{eid}/coverage"),
        ("get", f"/bianca/engagements/{eid}/ledger"),
        ("get", f"/bianca/engagements/{eid}/scorecard"),
        ("get", f"/bianca/engagements/{eid}/identity"),
        ("get", f"/bianca/engagements/{eid}/trainer/stats"),
        ("get", f"/bianca/engagements/{eid}/navigator/attack.json"),
        ("get", f"/killchain/engagements/{eid}/runs"),
        ("get", f"/mirage/engagements/{eid}/runs"),
        ("get", f"/engagements/{eid}/checkpoints"),
        ("get", f"/targets/{tid}"),
        ("get", f"/targets/{tid}/dossier"),
        ("get", f"/targets/{tid}/attack-surface"),
    ]:
        r = client.request(method, path, headers=op)
        assert r.status_code == 403, f"{path} returned {r.status_code}"
        assert r.json()["detail"]["reason"] == "not_a_member", path


def test_non_member_cannot_read_bianca_campaign_resources(
    client: TestClient, users: Users, world: World
) -> None:
    from tests.norman_helpers import pretext_id

    eid, tid = _make_foreign_engagement(client, users)
    lead = users.headers("lead")
    pid = pretext_id(client, users, "Supplier onboarding — document review")
    cid = client.post(
        f"/norman/engagements/{eid}/campaigns",
        json={
            "name": "Foreign campaign",
            "channel": "email",
            "pretext_id": pid,
            "recipient_target_ids": [tid],
        },
        headers=lead,
    ).json()["id"]
    # operator is a member of `world`, not of the foreign campaign's engagement.
    op = users.headers("operator")
    for method, path in [
        ("get", f"/bianca/campaigns/{cid}/artifacts"),
        ("get", f"/bianca/campaigns/{cid}/mirror"),
        ("post", f"/bianca/campaigns/{cid}/artifacts"),
    ]:
        r = client.request(method, path, headers=op)
        assert r.status_code == 403, f"{path} returned {r.status_code}"
        assert r.json()["detail"]["reason"] == "not_a_member", path


def test_non_member_cannot_mutate(client: TestClient, users: Users, world: World) -> None:
    eid, tid = _make_foreign_engagement(client, users)
    op = users.headers("operator")
    assert (
        client.post(
            f"/engagements/{eid}/targets", json={"name": "x", "org": "y"}, headers=op
        ).status_code
        == 403
    )
    # Operational: the gate refuses a non-member before any commission decision.
    assert client.post(f"/targets/{tid}/collect", headers=op).status_code == 403


def test_list_engagements_is_scoped_to_membership(
    client: TestClient, users: Users, world: World
) -> None:
    eid, _ = _make_foreign_engagement(client, users)
    op_list = client.get("/engagements", headers=users.headers("operator")).json()
    ids = {e["id"] for e in op_list}
    assert world.engagement_id in ids  # operator is a member of world
    assert eid not in ids  # but not of the foreign engagement
    # The lead created both, so the lead sees both.
    lead_ids = {e["id"] for e in client.get("/engagements", headers=users.headers("lead")).json()}
    assert {world.engagement_id, eid} <= lead_ids


def test_lead_can_add_and_remove_a_member(client: TestClient, users: Users) -> None:
    eid, tid = _make_foreign_engagement(client, users)
    op = users.headers("operator")
    lead = users.headers("lead")
    assert client.get(f"/targets/{tid}", headers=op).status_code == 403
    # Enrol the operator ...
    assert users.operator.id is not None
    r = client.post(
        f"/engagements/{eid}/members", json={"user_id": users.operator.id}, headers=lead
    )
    assert r.status_code == 201
    assert client.get(f"/targets/{tid}", headers=op).status_code == 200
    # ... then remove them again.
    assert (
        client.delete(f"/engagements/{eid}/members/{users.operator.id}", headers=lead).status_code
        == 204
    )
    assert client.get(f"/targets/{tid}", headers=op).status_code == 403


def test_adding_a_member_is_lead_only(client: TestClient, users: Users, world: World) -> None:
    assert users.observer.id is not None
    r = client.post(
        f"/engagements/{world.engagement_id}/members",
        json={"user_id": users.observer.id},
        headers=users.headers("operator"),
    )
    assert r.status_code == 403  # operator is a member but not a lead


def test_operations_still_work_for_members(client: TestClient, users: Users, clock: Clock) -> None:
    # A full world (operator enrolled) still collects OSINT — entitlement doesn't break the path.
    w = build_world(client, users, clock)
    r = client.post(f"/targets/{w.in_scope_id}/collect", headers=users.headers("operator"))
    assert r.status_code == 200, r.text
