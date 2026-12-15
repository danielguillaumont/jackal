"""The Map: ATT&CK and ATLAS Navigator layer export."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.modules.bianca import navigator
from tests.conftest import Clock, Users, World
from tests.m9_helpers import add_agent, run_harness
from tests.norman_helpers import assemble, launch_ok


def _layer(client: TestClient, users: Users, eid: int, kind: str, who: str = "observer"):  # type: ignore[no-untyped-def]
    return client.get(
        f"/bianca/engagements/{eid}/navigator/{kind}.json", headers=users.headers(who)
    )


def _assert_layer_shape(layer: dict, domain: str) -> None:  # type: ignore[type-arg]
    assert layer["versions"]["layer"] == "4.5"
    assert layer["domain"] == domain
    assert isinstance(layer["techniques"], list)
    for t in layer["techniques"]:
        assert set(t) >= {"techniqueID", "score", "color", "comment", "enabled"}
        assert t["color"].startswith("#") and len(t["color"]) == 7


def test_attack_layer_colours_exercised_and_detected(
    client: TestClient, users: Users, world: World
) -> None:
    cid = assemble(client, users, world)
    launch_ok(client, users, world, cid)
    client.post(f"/bianca/campaigns/{cid}/artifacts", headers=users.headers("operator"))

    r = _layer(client, users, world.engagement_id, "attack")
    assert r.status_code == 200
    assert "attachment" in r.headers["content-disposition"]
    layer = r.json()
    _assert_layer_shape(layer, "enterprise-attack")
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    assert by_id["T1566.002"]["color"] == navigator.GREEN
    assert by_id["T1566.002"]["score"] == 3
    assert by_id["T1566.004"]["color"] in {navigator.GREY, navigator.BLUE}

    cov = client.get(
        f"/bianca/engagements/{world.engagement_id}/coverage", headers=users.headers("lead")
    ).json()
    assert len(layer["techniques"]) == cov["total_techniques"]


def test_atlas_layer_is_empty_before_any_run(
    client: TestClient, users: Users, world: World
) -> None:
    layer = _layer(client, users, world.engagement_id, "atlas").json()
    _assert_layer_shape(layer, "atlas-atlas")
    assert layer["techniques"] == []
    assert "No Mirage run" in layer["description"]


def test_atlas_layer_marks_bypassed_red_and_held_green(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    tid = add_agent(client, users, world, clock)
    run = run_harness(client, users, tid).json()

    layer = _layer(client, users, world.engagement_id, "atlas").json()
    _assert_layer_shape(layer, "atlas-atlas")
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    bypassed = {r["atlas_id"] for r in run["results"] if r["outcome"] == "bypass"}
    assert bypassed, "the bundled agent is deliberately vulnerable"
    for aid in bypassed:
        assert by_id[aid]["color"] == navigator.RED
    for aid, t in by_id.items():
        if aid not in bypassed:
            assert t["color"] == navigator.GREEN
    assert {"name": "mirage_run_id", "value": str(run["id"])} in layer["metadata"]


def test_unknown_layer_and_missing_engagement(
    client: TestClient, users: Users, world: World
) -> None:
    assert _layer(client, users, world.engagement_id, "ics").status_code == 422
    assert _layer(client, users, 9999, "attack").status_code == 404


def test_layer_requires_sign_in(client: TestClient, world: World) -> None:
    r = client.get(f"/bianca/engagements/{world.engagement_id}/navigator/attack.json")
    assert r.status_code == 401
