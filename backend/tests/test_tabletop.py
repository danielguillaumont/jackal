"""The Winthrop Room: a board tabletop that quotes the engagement's own results."""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.models.audit import AuditEvent
from app.modules.tabletop import service
from tests.conftest import Users, World

SCENARIO = "winthrop-identity-breach"


def _start(client: TestClient, users: Users, eid: int) -> dict[str, Any]:
    r = client.post(
        f"/tabletop/engagements/{eid}/sessions",
        json={"scenario_id": SCENARIO},
        headers=users.headers("observer"),
    )
    assert r.status_code == 201, r.text
    return dict(r.json())


def _answer(client: TestClient, users: Users, sid: int, inject: str, option: str):  # type: ignore[no-untyped-def]
    return client.post(
        f"/tabletop/sessions/{sid}/answer",
        json={"inject_id": inject, "option_id": option},
        headers=users.headers("lead"),
    )


DEEPFAKE = "deepfake-wire-transfer"


def test_scenarios_load_and_every_inject_has_a_best_answer() -> None:
    sc = service.scenarios()[SCENARIO]
    assert len(sc.injects) == 5 and sc.max_score == 10
    assert all(any(o.score == 2 for o in i.options) for i in sc.injects)


def test_multiple_scenario_packs_load_from_separate_files() -> None:
    all_scenarios = service.scenarios()
    # Both the identity pack and the purpose-built deepfake-finance pack are present.
    assert {SCENARIO, DEEPFAKE} <= set(all_scenarios)
    deep = all_scenarios[DEEPFAKE]
    assert len(deep.injects) == 6 and deep.max_score == 12
    assert all(any(o.score == 2 for o in i.options) for i in deep.injects)
    # It renders this engagement's facts (placeholders resolve against the frozen fact set).
    assert any("{ai_line}" in i.narrative for i in deep.injects)


def test_deepfake_pack_can_be_played_end_to_end(
    client: TestClient, users: Users, world: World
) -> None:
    r = client.post(
        f"/tabletop/engagements/{world.engagement_id}/sessions",
        json={"scenario_id": DEEPFAKE},
        headers=users.headers("observer"),
    )
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    nxt = r.json()["next"]
    # The first inject's narrative has had its {click_rate} placeholder substituted.
    assert "{" not in nxt["narrative"]
    while nxt is not None:
        best = next(o for o in nxt["options"] if True)  # pick any valid option to advance
        got = _answer(client, users, sid, nxt["id"], best["id"])
        assert got.status_code == 200, got.text
        nxt = got.json()["next"]


def test_injects_quote_this_engagement(client: TestClient, users: Users, world: World) -> None:
    eid = world.engagement_id
    client.post(
        "/killchain/chains/chain-mfa-fatigue/run",
        json={"target_id": world.in_scope_id},
        headers=users.headers("operator"),
    )
    s = _start(client, users, eid)
    assert s["next"]["id"] == "w1" and "{" not in s["next"]["narrative"]
    assert "none (no lure was sent)" in s["next"]["narrative"]
    assert all(set(o) == {"id", "text"} for o in s["next"]["options"]), "scores stay hidden"
    s = _answer(client, users, s["id"], "w1", "a").json()
    assert "caught 3 of 3 emulated identity attack stages" in s["next"]["narrative"]


def test_full_session_scores_and_audits(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    s = _start(client, users, world.engagement_id)
    picks = {"w1": "a", "w2": "b", "w3": "a", "w4": "c", "w5": "a"}
    for inject, option in picks.items():
        r = _answer(client, users, s["id"], inject, option)
        assert r.status_code == 200, r.text
        s = r.json()
    assert s["next"] is None and s["finished_at"] is not None
    assert (s["score"], s["max_score"]) == (8, 10)
    w2 = next(a for a in s["answers"] if a["inject_id"] == "w2")
    assert w2["score"] == 1 and "session" in w2["consequence"] and w2["best"].startswith("Revoke")
    actions = [e.action for e in session.exec(select(AuditEvent)).all()]
    assert actions.count("tabletop.started") == 1 and actions.count("tabletop.finished") == 1
    again = _answer(client, users, s["id"], "w5", "a")
    assert again.status_code == 409 and again.json()["detail"] == "tabletop_finished"


def test_answers_must_follow_the_script(client: TestClient, users: Users, world: World) -> None:
    s = _start(client, users, world.engagement_id)
    skip = _answer(client, users, s["id"], "w3", "a")
    assert skip.status_code == 409 and skip.json()["detail"] == "not_the_current_inject"
    assert _answer(client, users, s["id"], "w1", "z").json()["detail"] == "unknown_option"
    h = users.headers("lead")
    bad = client.post(
        f"/tabletop/engagements/{world.engagement_id}/sessions",
        json={"scenario_id": "x"},
        headers=h,
    )
    assert bad.status_code == 404
    assert client.get("/tabletop/sessions/999", headers=h).status_code == 404
    assert client.get("/tabletop/scenarios").status_code == 401
    listed = client.get(f"/tabletop/engagements/{world.engagement_id}/sessions", headers=h).json()
    assert [x["id"] for x in listed] == [s["id"]]
