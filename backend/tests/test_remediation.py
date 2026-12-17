"""Remediation tracking: findings followed until evidence verifies the fix."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient
from sqlmodel import Session

from app.core import audit
from app.modules.debrief import remediation
from tests.conftest import Users, World

BLIND = "Identity detections are blind in the client's own logs"


def _fire(client: TestClient, users: Users, world: World, sample: str) -> int:
    r = client.post(
        f"/bianca/engagements/{world.engagement_id}/test-fire/sample",
        params={"sample": sample},
        headers=users.headers("operator"),
    )
    assert r.status_code == 201, r.text
    return int(r.json()["run"]["id"])


def _tracker(client: TestClient, users: Users, world: World, who: str = "lead") -> dict[str, Any]:
    r = client.get(f"/engagements/{world.engagement_id}/remediation", headers=users.headers(who))
    assert r.status_code == 200, r.text
    return r.json()


def _item(tracker: dict[str, Any], finding: str) -> dict[str, Any]:
    return next(i for i in tracker["items"] if i["finding"] == finding)


def _patch(client: TestClient, users: Users, item_id: int, who: str, **body: Any) -> Any:
    return client.patch(f"/remediation/{item_id}", json=body, headers=users.headers(who))


def test_a_later_test_fire_verifies_a_fix_and_a_regression_reopens_it(
    client: TestClient, users: Users, world: World
) -> None:
    _fire(client, users, world, "portal-signins-only")
    item = _item(_tracker(client, users, world), BLIND)
    assert item["status"] == "open" and item["still_raised"] and item["severity"] == "high"

    r = _patch(client, users, item["id"], "operator", owner="SOC: R. Okafor", status="in_progress")
    assert r.status_code == 200 and r.json()["owner"] == "SOC: R. Okafor"
    assert _patch(client, users, item["id"], "operator", status="fixed").json()["status"] == "fixed"

    # Saying it's fixed isn't enough; the next Test Fire on the full export is the evidence.
    run = _fire(client, users, world, "graph-full")
    item = _item(_tracker(client, users, world), BLIND)
    assert item["status"] == "verified" and not item["still_raised"]
    assert item["verified_by"] == f"Test Fire run #{run}"

    # The pipeline breaks again: the finding comes back open.
    _fire(client, users, world, "portal-signins-only")
    item = _item(_tracker(client, users, world), BLIND)
    assert item["status"] == "open" and item["verified_by"] == ""


def test_baseline_runs_do_not_count_as_evidence(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    from pathlib import Path

    _fire(client, users, world, "portal-signins-only")
    before = len(audit.list_events(session, world.engagement_id, limit=500))
    full = Path(__file__).resolve().parents[2] / "fixtures" / "testfire" / "graph_signins.json"
    r = client.post(
        f"/bianca/engagements/{world.engagement_id}/test-fire?baseline=true",
        content=full.read_bytes(),
        headers={**users.headers("operator"), "Content-Type": "application/json"},
    )
    assert r.status_code == 201, r.text
    events = audit.list_events(session, world.engagement_id, limit=500)
    new = [e.action for e in events[: len(events) - before]]
    assert new  # the run itself is recorded
    assert "remediation.synced" not in new


def test_nobody_can_mark_a_finding_verified_by_hand(
    client: TestClient, users: Users, world: World
) -> None:
    _fire(client, users, world, "portal-signins-only")
    item = _item(_tracker(client, users, world), BLIND)
    r = _patch(client, users, item["id"], "lead", status="verified")
    assert r.status_code == 422 and r.json()["detail"] == "verified_needs_evidence_run_a_sync"
    assert _patch(client, users, item["id"], "lead", status="bogus").status_code == 422


def test_only_the_client_accepts_a_risk_with_a_reason_and_an_expiry(
    client: TestClient, users: Users, world: World
) -> None:
    _fire(client, users, world, "portal-signins-only")
    item = _item(_tracker(client, users, world), BLIND)
    soon = (datetime.now(UTC) + timedelta(days=90)).isoformat()

    team = _patch(
        client,
        users,
        item["id"],
        "lead",
        status="risk_accepted",
        accepted_reason="x",
        accepted_until=soon,
    )
    assert team.status_code == 403
    assert team.json()["detail"] == "risk_acceptance_is_the_clients_decision"

    no_reason = _patch(
        client, users, item["id"], "observer", status="risk_accepted", accepted_until=soon
    )
    assert no_reason.status_code == 422
    too_long = (datetime.now(UTC) + timedelta(days=400)).isoformat()
    long = _patch(
        client,
        users,
        item["id"],
        "observer",
        status="risk_accepted",
        accepted_reason="Legacy app",
        accepted_until=too_long,
    )
    assert long.status_code == 422
    assert _patch(client, users, item["id"], "observer", owner="me").status_code == 403

    ok = _patch(
        client,
        users,
        item["id"],
        "observer",
        status="risk_accepted",
        accepted_reason="Log export for AuditLogs is budgeted for Q2",
        accepted_until=soon,
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["status"] == "risk_accepted"
    # The team can't overturn the client's decision; the client can take it back.
    blocked = _patch(client, users, item["id"], "operator", status="in_progress")
    assert blocked.status_code == 409
    back = _patch(client, users, item["id"], "observer", status="open")
    assert back.status_code == 200 and back.json()["accepted_reason"] == ""


def test_an_expired_acceptance_reopens_on_the_next_sync(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    _fire(client, users, world, "portal-signins-only")
    item = _item(_tracker(client, users, world), BLIND)
    soon = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    _patch(
        client,
        users,
        item["id"],
        "observer",
        status="risk_accepted",
        accepted_reason="Accepted for now",
        accepted_until=soon,
    )

    later = datetime.now(UTC) + timedelta(days=31)
    moved = remediation.sync(session, users.lead, world.engagement_id, later, trigger="monthly")
    assert any(t.key == BLIND and t.after == "open" for t in moved)
    assert remediation.by_key(session, world.engagement_id)[BLIND].status == "open"


def test_every_change_is_audited(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    _fire(client, users, world, "portal-signins-only")
    item = _item(_tracker(client, users, world), BLIND)
    _patch(client, users, item["id"], "operator", status="in_progress", owner="SOC")
    events = audit.list_events(session, world.engagement_id, limit=500)
    synced = next(e for e in events if e.action == "remediation.synced")
    assert synced.payload_json["trigger"].startswith("Test Fire run #")
    updated = next(e for e in events if e.action == "remediation.updated")
    assert updated.payload_json["finding"] == BLIND
    assert (
        updated.payload_json["from"] == "open" and updated.payload_json["status"] == "in_progress"
    )
    assert audit.verify_chain(session, world.engagement_id).valid


def test_the_debrief_shows_each_findings_remediation_status(
    client: TestClient, users: Users, world: World
) -> None:
    _fire(client, users, world, "portal-signins-only")
    item = _item(_tracker(client, users, world), BLIND)
    _patch(client, users, item["id"], "operator", status="in_progress", owner="SOC")
    r = client.post(f"/engagements/{world.engagement_id}/debriefs", headers=users.headers("lead"))
    assert r.status_code == 201, r.text
    md = client.get(f"/debriefs/{r.json()['id']}/report.md", headers=users.headers("lead")).text
    assert "**Remediation:** in progress, owner SOC" in md
    blind = next(f for f in r.json()["report"]["findings"] if f["title"] == BLIND)
    assert blind["status"] == "in_progress"


def test_manual_recheck_and_membership(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    r = client.post(
        f"/engagements/{world.engagement_id}/remediation/sync", headers=users.headers("operator")
    )
    assert r.status_code == 200
    assert (
        client.post(
            f"/engagements/{world.engagement_id}/remediation/sync",
            headers=users.headers("observer"),
        ).status_code
        == 403
    )

    from app.core.security import create_access_token, hash_password
    from app.models.enums import Role
    from app.models.user import User

    outsider = User(
        email="x@jackal.test",
        display_name="X",
        hashed_password=hash_password("password"),
        role=Role.lead,
    )
    session.add(outsider)
    session.commit()
    session.refresh(outsider)
    assert outsider.id is not None
    h = {"Authorization": f"Bearer {create_access_token(outsider.id, 'lead')}"}
    assert client.get(f"/engagements/{world.engagement_id}/remediation", headers=h).status_code in (
        403,
        404,
    )
    items = r.json()["tracker"]["items"]
    if items:
        assert client.patch(
            f"/remediation/{items[0]['id']}", json={"note": "x"}, headers=h
        ).status_code in (403, 404)


def test_describe_reads_like_a_sentence() -> None:
    from app.models.remediation import RemediationItem

    row = RemediationItem(
        engagement_id=1, key="k", status="verified", verified_by="Test Fire run #4"
    )
    assert remediation.describe(row) == "verified fixed (Test Fire run #4)"
    row.status, row.accepted_reason = "risk_accepted", "budget"
    row.accepted_until = datetime(2027, 3, 1, tzinfo=UTC)
    assert remediation.describe(row) == "risk accepted by the client until 2027-03-01: budget"
