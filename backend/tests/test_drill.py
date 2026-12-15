"""Drill: SOC triage over an emulated chain run, scored."""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.models.audit import AuditEvent
from tests.conftest import Users, World


def _run(client: TestClient, users: Users, world: World) -> dict[str, Any]:
    r = client.post(
        "/killchain/chains/chain-aitm/run",
        json={"target_id": world.in_scope_id},
        headers=users.headers("operator"),
    )
    assert r.status_code == 200, r.text
    return dict(r.json())


def _start(client: TestClient, users: Users, run_id: int, who: str = "observer") -> dict[str, Any]:
    r = client.post(f"/drills/runs/{run_id}", headers=users.headers(who))
    assert r.status_code == 201, r.text
    return dict(r.json())


def _submit(client: TestClient, users: Users, drill_id: int, answers: list[dict[str, Any]]):  # type: ignore[no-untyped-def]
    return client.post(
        f"/drills/{drill_id}/submit",
        json={"answers": answers},
        headers=users.headers("observer"),
    )


def test_queue_mixes_run_and_baseline_without_labels(
    client: TestClient, users: Users, world: World
) -> None:
    run = _run(client, users, world)
    drill = _start(client, users, run["id"])
    malicious = {e for s in run["stages"] for e in s["events"]}
    queue = drill["queue"]
    ids = {q["id"] for q in queue}
    assert malicious < ids, "every event the run appended is in the queue, plus baseline"
    assert drill["result"] is None
    assert [q["time_generated"] for q in queue] == sorted(q["time_generated"] for q in queue)
    for q in queue:
        assert set(q) == {"id", "log_table", "time_generated", "event"}
        assert not any(k.startswith("_") for k in q["event"]), "no fixture labels leak"


def test_perfect_triage_scores_100(client: TestClient, users: Users, world: World) -> None:
    run = _run(client, users, world)
    drill = _start(client, users, run["id"])
    stage_of = {e: s for s in run["stages"] for e in s["events"]}
    answers = [
        {
            "event_id": q["id"],
            "verdict": "malicious" if q["id"] in stage_of else "benign",
            **({"technique": stage_of[q["id"]]["attack_id"]} if q["id"] in stage_of else {}),
        }
        for q in drill["queue"]
    ]
    r = _submit(client, users, drill["id"], answers)
    assert r.status_code == 200, r.text
    res = r.json()["result"]
    assert res["score"] == 100 and res["recall"] == 1.0 and res["precision"] == 1.0
    assert res["false_positives"] == 0 and res["missed"] == 0
    assert all(s["caught"] and s["technique_named"] for s in res["stages"])
    assert res["first_caught_stage"] == min(s["order"] for s in res["stages"])


def test_partial_triage_and_false_positives(client: TestClient, users: Users, world: World) -> None:
    run = _run(client, users, world)
    drill = _start(client, users, run["id"])
    stage_of = {e: s for s in run["stages"] for e in s["events"]}
    last_stage = max(s["order"] for s in run["stages"] if s["events"])
    late = [e for e, s in stage_of.items() if s["order"] == last_stage]
    benign = [q["id"] for q in drill["queue"] if q["id"] not in stage_of]
    answers = [{"event_id": e, "verdict": "malicious", "technique": "T1003"} for e in late]
    answers.append({"event_id": benign[0], "verdict": "malicious"})
    res = _submit(client, users, drill["id"], answers).json()["result"]
    assert res["true_positives"] == len(late) and res["false_positives"] == 1
    assert res["missed"] == len(stage_of) - len(late)
    assert res["technique_accuracy"] == 0.0
    assert res["first_caught_stage"] == last_stage
    assert 0 < res["score"] < 100


def test_sub_technique_counts_as_its_parent(client: TestClient, users: Users, world: World) -> None:
    run = _run(client, users, world)
    drill = _start(client, users, run["id"])
    stage_of = {e: s for s in run["stages"] for e in s["events"]}
    answers = [
        {"event_id": e, "verdict": "malicious", "technique": s["attack_id"].split(".")[0]}
        for e, s in stage_of.items()
    ]
    res = _submit(client, users, drill["id"], answers).json()["result"]
    assert res["technique_accuracy"] == 1.0


def test_drill_rules_and_audit(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    run = _run(client, users, world)
    drill = _start(client, users, run["id"])
    first = drill["queue"][0]["id"]

    dup = [{"event_id": first, "verdict": "benign"}] * 2
    assert _submit(client, users, drill["id"], dup).json()["detail"] == "duplicate_event_answer"
    stranger = [{"event_id": 999_999, "verdict": "benign"}]
    assert _submit(client, users, drill["id"], stranger).json()["detail"] == "event_not_in_drill"
    bad_tech = [{"event_id": first, "verdict": "malicious", "technique": "AITM"}]
    assert _submit(client, users, drill["id"], bad_tech).status_code == 422

    assert _submit(client, users, drill["id"], []).status_code == 200
    again = _submit(client, users, drill["id"], [])
    assert again.status_code == 409 and again.json()["detail"] == "drill_already_submitted"

    actions = [e.action for e in session.exec(select(AuditEvent)).all()]
    assert actions.count("drill.started") == 1 and actions.count("drill.submitted") == 1
    listed = client.get(
        f"/drills/engagements/{world.engagement_id}", headers=users.headers("observer")
    ).json()
    assert [d["id"] for d in listed] == [drill["id"]] and listed[0]["result"]["score"] == 0

    h = users.headers("lead")
    assert client.post("/drills/runs/999", headers=h).status_code == 404
    assert client.get("/drills/999", headers=h).status_code == 404
    assert client.post(f"/drills/runs/{run['id']}").status_code == 401
