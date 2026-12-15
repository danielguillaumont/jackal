"""Bianca's Ledger: the purple-team scorecard."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.models.audit import AuditEvent
from tests.conftest import Users, World


def _record(client: TestClient, users: Users, eid: int, who: str = "operator", **body):  # type: ignore[no-untyped-def]
    return client.post(f"/bianca/engagements/{eid}/ledger", json=body, headers=users.headers(who))


def test_scorecard_rates_gaps_and_latest_outcome(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    eid = world.engagement_id
    assert (
        _record(
            client,
            users,
            eid,
            technique="T1566.002",
            outcome="alerted",
            minutes_to_detect=12,
            source="campaign #1",
        ).status_code
        == 201
    )
    assert _record(client, users, eid, technique="T1557", outcome="missed").status_code == 201
    assert (
        _record(
            client, users, eid, technique="AML.T0051", outcome="logged", minutes_to_detect=90
        ).status_code
        == 201
    )
    assert (
        _record(
            client, users, eid, technique="T1557", outcome="blocked", minutes_to_detect=0
        ).status_code
        == 201
    )

    card = client.get(f"/bianca/engagements/{eid}/scorecard", headers=users.headers("observer"))
    body = card.json()
    assert body["entries"] == 4
    assert body["by_outcome"] == {"blocked": 1, "alerted": 1, "logged": 1, "missed": 1}
    assert body["detection_rate"] == 0.5 and body["visibility_rate"] == 0.75
    assert body["mean_minutes_to_detect"] == 34.0
    latest = {t["technique"]: t["latest"] for t in body["techniques"]}
    assert latest["T1557"] == "blocked", "the latest entry wins"
    assert body["gaps"] == ["AML.T0051"]

    events = session.exec(select(AuditEvent).where(AuditEvent.action == "ledger.recorded")).all()
    assert len(events) == 4
    verify = client.get(f"/engagements/{eid}/audit/verify", headers=users.headers("lead")).json()
    assert verify["valid"] is True


def test_empty_scorecard(client: TestClient, users: Users, world: World) -> None:
    body = client.get(
        f"/bianca/engagements/{world.engagement_id}/scorecard", headers=users.headers("lead")
    ).json()
    assert body["entries"] == 0 and body["detection_rate"] == 0.0
    assert body["mean_minutes_to_detect"] is None and body["gaps"] == []


def test_ledger_validation_and_roles(client: TestClient, users: Users, world: World) -> None:
    eid = world.engagement_id
    assert (
        _record(client, users, eid, "observer", technique="T1557", outcome="missed").status_code
        == 403
    )
    assert (
        _record(client, users, eid, technique="not-a-technique", outcome="missed").status_code
        == 422
    )
    assert _record(client, users, eid, technique="T1557", outcome="sort-of").status_code == 422
    assert (
        _record(
            client, users, eid, technique="T1557", outcome="missed", minutes_to_detect=5
        ).status_code
        == 422
    )
    assert (
        _record(client, users, eid, technique="T1557", outcome="alerted", password="x").status_code
        == 422
    ), "closed schema"
    assert _record(client, users, 999, technique="T1557", outcome="missed").status_code == 404
    listed = client.get(f"/bianca/engagements/{eid}/ledger", headers=users.headers("observer"))
    assert listed.status_code == 200 and listed.json() == []


def test_scorecard_flows_into_debrief(client: TestClient, users: Users, world: World) -> None:
    eid = world.engagement_id
    _record(client, users, eid, technique="T1566.002", outcome="alerted", minutes_to_detect=8)
    _record(client, users, eid, technique="T1557", outcome="missed")
    report = client.post(f"/engagements/{eid}/debriefs", headers=users.headers("lead")).json()
    card = report["report"]["purple_scorecard"]
    assert card["entries"] == 2 and card["gaps"] == ["T1557"]
    md = client.get(f"/debriefs/{report['id']}/report.md", headers=users.headers("observer")).text
    assert "## 9. Purple-team scorecard (Bianca's Ledger)" in md
    assert "Detection gaps" in md and "T1557" in md


def test_debrief_without_ledger_says_so(client: TestClient, users: Users, world: World) -> None:
    eid = world.engagement_id
    report = client.post(f"/engagements/{eid}/debriefs", headers=users.headers("lead")).json()
    assert report["report"]["purple_scorecard"] is None
    md = client.get(f"/debriefs/{report['id']}/report.md", headers=users.headers("observer")).text
    assert "No defensive outcomes were recorded" in md
