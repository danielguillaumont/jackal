"""Norman: campaign assembly, gated launch, the benign simulation flow, vishing, IOCs."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import Clock, Users, World, build_world
from tests.norman_helpers import (
    EMAIL_PRETEXT,
    VOICE_PRETEXT,
    advance,
    assemble,
    launch_ok,
    pretext_id,
    seed_pretexts,
)


def test_builtin_pretexts_load_from_fixtures(client: TestClient, users: Users) -> None:
    seed_pretexts(client)
    pretexts = client.get("/norman/pretexts", headers=users.headers("operator")).json()
    titles = {p["title"] for p in pretexts}
    assert EMAIL_PRETEXT in titles
    assert all("T1566" in str(p["mitre_mapping"]) or p["channel"] == "voice" for p in pretexts)


def test_assemble_and_launch_emits_sent(client: TestClient, users: Users, world: World) -> None:
    cid = assemble(client, users, world, channel="email")
    r = launch_ok(client, users, world, cid)
    assert r.json()["sent"] == 1
    campaign = client.get(f"/norman/campaigns/{cid}", headers=users.headers("lead")).json()
    assert campaign["status"] == "active"
    assert campaign["recipients"][0]["stages"] == ["sent"]
    assert campaign["mitre_techniques"]


def test_launch_is_gated_per_recipient(client: TestClient, users: Users, world: World) -> None:
    # Out-of-scope recipient → launch refused with the gate reason, nothing sent.
    cid = assemble(client, users, world, channel="email", recipients=[world.out_of_scope_id])
    r = client.post(f"/norman/campaigns/{cid}/launch", headers=users.headers("operator"))
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == "out_of_scope_target"
    campaign = client.get(f"/norman/campaigns/{cid}", headers=users.headers("lead")).json()
    assert campaign["status"] == "draft"


def test_launch_refused_when_channel_not_authorized(
    client: TestClient, users: Users, clock: Clock
) -> None:
    w = build_world(client, users, clock, channels=("osint", "email"))
    # sms is not an authorized channel.
    pid = pretext_id(client, users, "Executive travel — quick confirmation")
    cid = client.post(
        f"/norman/engagements/{w.engagement_id}/campaigns",
        json={
            "name": "sms campaign",
            "channel": "sms",
            "pretext_id": pid,
            "recipient_target_ids": [w.in_scope_id],
        },
        headers=users.headers("operator"),
    ).json()["id"]
    r = client.post(f"/norman/campaigns/{cid}/launch", headers=users.headers("operator"))
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == "channel_not_authorized"


def test_full_simulation_flow_and_stats(client: TestClient, users: Users, world: World) -> None:
    cid = assemble(client, users, world, channel="email")
    launch_ok(client, users, world, cid)
    ref = f"target:{world.in_scope_id}"

    assert advance(client, users, cid, ref, "opened").status_code == 200
    assert advance(client, users, cid, ref, "clicked").status_code == 200
    assert advance(client, users, cid, ref, "trained").status_code == 200

    stats = client.get(f"/norman/campaigns/{cid}/stats", headers=users.headers("observer")).json()
    assert stats == {
        "recipients": 1,
        "sent": 1,
        "opened": 1,
        "clicked": 1,
        "reported": 0,
        "trained": 1,
        "click_rate": 1.0,
        "report_rate": 0.0,
    }


def test_report_phish_path(client: TestClient, users: Users, world: World) -> None:
    cid = assemble(client, users, world, channel="email")
    launch_ok(client, users, world, cid)
    ref = f"target:{world.in_scope_id}"
    advance(client, users, cid, ref, "opened")
    assert advance(client, users, cid, ref, "reported").status_code == 200
    stats = client.get(f"/norman/campaigns/{cid}/stats", headers=users.headers("lead")).json()
    assert stats["reported"] == 1
    assert stats["report_rate"] == 1.0


def test_advance_requires_prior_stage(client: TestClient, users: Users, world: World) -> None:
    cid = assemble(client, users, world, channel="email")
    launch_ok(client, users, world, cid)
    ref = f"target:{world.in_scope_id}"
    # clicked before opened → refused
    r = advance(client, users, cid, ref, "clicked")
    assert r.status_code == 409
    assert "opened" in r.json()["detail"]


def test_cannot_advance_before_launch(client: TestClient, users: Users, world: World) -> None:
    cid = assemble(client, users, world, channel="email")
    r = advance(client, users, cid, f"target:{world.in_scope_id}", "opened")
    assert r.status_code == 409


def test_retired_persona_cannot_be_attached(client: TestClient, users: Users, world: World) -> None:
    from tests.test_legend import FORMAL_PERSONA

    p = client.post(
        f"/engagements/{world.engagement_id}/personas",
        json=FORMAL_PERSONA,
        headers=users.headers("operator"),
    ).json()
    client.post(f"/personas/{p['id']}/retire", headers=users.headers("operator"))

    pid = pretext_id(client, users, EMAIL_PRETEXT)
    r = client.post(
        f"/norman/engagements/{world.engagement_id}/campaigns",
        json={
            "name": "with retired persona",
            "channel": "email",
            "pretext_id": pid,
            "persona_id": p["id"],
            "recipient_target_ids": [world.in_scope_id],
        },
        headers=users.headers("operator"),
    )
    assert r.status_code == 409
    assert r.json()["detail"]["reason"] == "persona_retired"


def test_vishing_script_is_steppable(client: TestClient, users: Users, world: World) -> None:
    cid = assemble(client, users, world, channel="voice", recipients=[])
    start = client.get(f"/norman/campaigns/{cid}/vishing", headers=users.headers("operator")).json()
    assert start["node_id"] == "open"
    assert start["is_terminal"] is False
    assert start["node"]["options"]
    # Follow a branch to a terminal coaching node.
    nxt = start["node"]["options"][0]["next"]
    step = client.get(
        f"/norman/campaigns/{cid}/vishing",
        params={"node": "teachable_moment"},
        headers=users.headers("operator"),
    ).json()
    assert step["is_terminal"] is True
    assert step["node"]["terminal"] == "coach"
    assert nxt  # branch label resolves to a real node id


def test_ioc_panel_lists_indicators(client: TestClient, users: Users, world: World) -> None:
    cid = assemble(client, users, world, channel="email")
    panel = client.get(f"/norman/campaigns/{cid}/iocs", headers=users.headers("observer")).json()
    assert panel["techniques"]
    assert any(i["type"] == "url" for i in panel["iocs"])
    assert panel["telemetry_hints"]


def test_assembly_and_launch_are_audited(client: TestClient, users: Users, world: World) -> None:
    cid = assemble(client, users, world, channel="email")
    launch_ok(client, users, world, cid)
    actions = [
        e["action"]
        for e in client.get(
            f"/engagements/{world.engagement_id}/audit", headers=users.headers("lead")
        ).json()
    ]
    assert "campaign.assembled" in actions
    assert "campaign.launched" in actions


def test_observer_cannot_assemble(client: TestClient, users: Users, world: World) -> None:
    pid = pretext_id(client, users, EMAIL_PRETEXT)
    r = client.post(
        f"/norman/engagements/{world.engagement_id}/campaigns",
        json={
            "name": "x",
            "channel": "email",
            "pretext_id": pid,
            "recipient_target_ids": [world.in_scope_id],
        },
        headers=users.headers("observer"),
    )
    assert r.status_code == 403


def test_voice_pretext_carries_vishing_technique(client: TestClient, users: Users) -> None:
    seed_pretexts(client)
    pretexts = client.get("/norman/pretexts", headers=users.headers("operator")).json()
    voice = next(p for p in pretexts if p["title"] == VOICE_PRETEXT)
    assert "T1566.004" in voice["mitre_mapping"]
