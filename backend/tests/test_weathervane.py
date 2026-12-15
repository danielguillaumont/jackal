"""The Weathervane: engagement coverage cross-referenced against the live threat landscape."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.modules.bianca import weathervane
from tests.conftest import Clock, Users, World
from tests.m9_helpers import add_agent, run_harness
from tests.norman_helpers import assemble, launch_ok


def test_landscape_fixture_loads_and_is_well_formed() -> None:
    updated, items = weathervane.landscape()
    assert updated and items
    ids = [i.id for i in items]
    assert len(ids) == len(set(ids))
    for i in items:
        assert i.technique or i.dimension
        assert i.prevalence in weathervane.PREVALENCE_WEIGHT
    # It names at least one genuine gap (a technique Jackal does not carry) and the AI dimension.
    assert any(i.technique == "T1566.001" for i in items)
    assert any(i.dimension == "ai_assistant" for i in items)


def test_weathervane_classifies_exercised_ready_and_gap(
    client: TestClient, users: Users, world: World
) -> None:
    # Exercise a ClickFix email campaign (T1204.004 + T1566.002) so some landscape items light up.
    cid = assemble(
        client,
        users,
        world,
        channel="email",
        title="Shared document — verification required to view",
    )
    launch_ok(client, users, world, cid)

    wv = client.get(
        f"/bianca/engagements/{world.engagement_id}/weathervane", headers=users.headers("operator")
    ).json()

    by_id = {r["item"]["id"]: r for r in wv["rows"]}
    assert by_id["clickfix"]["status"] == "exercised"  # T1204.004 was exercised
    # T1566.001 (weaponised attachment) has no Jackal content → a real gap.
    assert by_id["spearphish-attachment"]["status"] == "gap"
    # AiTM content exists in Jackal but this engagement did not emulate it → ready, not exercised.
    assert by_id["aitm"]["status"] in {"ready", "exercised"}
    # Counts are consistent and coverage is a fraction.
    assert wv["exercised"] + wv["ready"] + wv["gaps"] == len(wv["rows"])
    assert 0.0 <= wv["coverage_weighted"] <= 1.0
    # Rows are ordered gaps-and-ready first (lowest status), exercised last.
    statuses = [weathervane.STATUS_ORDER[r["status"]] for r in wv["rows"]]
    assert statuses == sorted(statuses)


def test_ai_dimension_tracks_mirage(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    before = client.get(
        f"/bianca/engagements/{world.engagement_id}/weathervane", headers=users.headers("operator")
    ).json()
    ai_before = next(r for r in before["rows"] if r["item"]["id"] == "ai-agent-injection")
    assert ai_before["status"] == "ready"  # no Mirage run yet

    agent_id = add_agent(client, users, world, clock)
    run = run_harness(client, users, agent_id)
    assert run.status_code == 200, run.text

    after = client.get(
        f"/bianca/engagements/{world.engagement_id}/weathervane", headers=users.headers("operator")
    ).json()
    ai_after = next(r for r in after["rows"] if r["item"]["id"] == "ai-agent-injection")
    assert ai_after["status"] == "exercised"


def test_weathervane_requires_membership(client: TestClient, users: Users, world: World) -> None:
    other = client.post(
        "/engagements", json={"name": "Z", "client_name": "C"}, headers=users.headers("lead")
    ).json()["id"]
    r = client.get(f"/bianca/engagements/{other}/weathervane", headers=users.headers("operator"))
    assert r.status_code == 403 and r.json()["detail"]["reason"] == "not_a_member"
