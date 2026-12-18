"""Readiness drift between Test Fire runs: a pipeline change that blinds a detection is caught."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from tests.conftest import Users, World

SIGNINS = json.loads(
    (
        Path(__file__).resolve().parents[2] / "fixtures" / "testfire" / "graph_signins.json"
    ).read_text()
)


def _post(client: TestClient, users: Users, eid: int, body: Any, **q: Any) -> Any:
    resp = client.post(
        f"/bianca/engagements/{eid}/test-fire",
        content=json.dumps(body).encode(),
        params=q,
        headers={**users.headers("operator"), "Content-Type": "application/octet-stream"},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _drift(client: TestClient, users: Users, eid: int) -> dict[str, Any]:
    resp = client.get(
        f"/bianca/engagements/{eid}/test-fire/drift", headers=users.headers("observer")
    )
    assert resp.status_code == 200, resp.text
    return resp.json()  # type: ignore[no-any-return]


def _without(field: str) -> dict[str, Any]:
    """The same export after a pipeline change stopped sending one field."""
    body = copy.deepcopy(SIGNINS)
    for row in body["value"]:
        row.pop(field, None)
    return body


def test_no_runs_and_first_run(client: TestClient, users: Users, world: World) -> None:
    eid = world.engagement_id
    assert _drift(client, users, eid)["status"] == "no_runs"
    _post(client, users, eid, SIGNINS)
    first = _drift(client, users, eid)
    assert first["status"] == "first_run" and first["compared_to_run_id"] is None
    assert first["timeline"]  # one point per detection already


def test_same_export_twice_is_stable(client: TestClient, users: Users, world: World) -> None:
    eid = world.engagement_id
    a = _post(client, users, eid, SIGNINS)["run"]["id"]
    b = _post(client, users, eid, SIGNINS)["run"]["id"]
    drift = _drift(client, users, eid)
    assert drift["status"] == "stable"
    assert (drift["latest_run_id"], drift["compared_to_run_id"]) == (b, a)
    assert [c for c in drift["changes"] if c["kind"] != "added"] == []


def test_a_field_that_stops_arriving_is_named(
    client: TestClient, users: Users, world: World
) -> None:
    eid = world.engagement_id
    _post(client, users, eid, SIGNINS)
    _post(client, users, eid, _without("ipAddress"))
    drift = _drift(client, users, eid)
    assert drift["status"] == "regressed"
    regressed = [c for c in drift["changes"] if c["kind"] == "regressed"]
    assert regressed, drift
    assert {c["detection_id"] for c in regressed} >= {"det-password-spray"}
    for c in regressed:
        assert any("IPAddress" in field for field in c["newly_missing"]), c
        assert (c["before"], c["after"], c["severity"]) == ("ready", "degraded", "medium")
        assert "stopped arriving" in c["message"]
    assert "lost readiness" in drift["summary"]

    # Fix the pipeline: the next run recovers.
    _post(client, users, eid, SIGNINS)
    again = _drift(client, users, eid)
    assert again["status"] == "improved"
    assert {c["kind"] for c in again["changes"]} == {"recovered"}


def test_a_volume_drop_is_flagged(client: TestClient, users: Users, world: World) -> None:
    eid = world.engagement_id
    _post(client, users, eid, SIGNINS)
    thin = copy.deepcopy(SIGNINS)
    # Keep the time span (first and last row) but lose most of the events in between.
    thin["value"] = [thin["value"][0], *thin["value"][1:-1][::6], thin["value"][-1]]
    _post(client, users, eid, thin)
    drift = _drift(client, users, eid)
    assert drift["volume"]["dropped"] is True and drift["status"] == "regressed"
    assert "log volume fell" in drift["summary"]


def test_only_comparable_runs_are_compared(client: TestClient, users: Users, world: World) -> None:
    eid = world.engagement_id
    _post(client, users, eid, SIGNINS)
    okta = client.post(
        f"/bianca/engagements/{eid}/test-fire/sample",
        params={"sample": "okta"},
        headers=users.headers("operator"),
    )
    assert okta.status_code == 201
    drift = _drift(client, users, eid)
    assert drift["status"] == "no_comparable_run" and drift["changes"] == []


def test_timeline_shows_each_detection_across_runs(
    client: TestClient, users: Users, world: World
) -> None:
    eid = world.engagement_id
    ids = [
        _post(client, users, eid, body)["run"]["id"] for body in (SIGNINS, _without("ipAddress"))
    ]
    drift = _drift(client, users, eid)
    for line in drift["timeline"]:
        assert [p["run_id"] for p in line["points"]] == ids


# --- the comparison rules, on hand-made run summaries ------------------------------------------


def _run(run_id: int, results: list[dict[str, Any]], baseline: bool = False) -> Any:
    from datetime import UTC, datetime, timedelta
    from types import SimpleNamespace

    start = datetime(2026, 12, 1, tzinfo=UTC)
    return SimpleNamespace(
        id=run_id,
        formats_json=["graph"],
        baseline=baseline,
        events=700,
        span_start=start,
        span_end=start + timedelta(days=7),
        results_json=results,
    )


def _det(det_id: str, readiness: str, missing: list[str] | None = None, fp: float | None = None):  # type: ignore[no-untyped-def]
    return {
        "id": det_id,
        "name": det_id.title(),
        "readiness": readiness,
        "missing": missing or [],
        "false_positives_per_day": fp,
    }


def test_rules_blind_dropped_and_noisier() -> None:
    from app.modules.bianca import drift

    before = _run(1, [_det("a", "ready"), _det("b", "ready"), _det("c", "ready", fp=0.5)], True)
    after = _run(2, [_det("a", "blind", ["X.f (in no row)"]), _det("c", "ready", fp=3.0)], True)
    out = drift.report(9, [before, after])
    kinds = {(c.detection_id, c.kind, c.severity) for c in out.changes}
    assert ("a", "regressed", "high") in kinds
    assert ("b", "dropped", "high") in kinds
    assert ("c", "noisier", "medium") in kinds
    assert out.status == "regressed" and out.changes[0].severity == "high"


def test_the_debrief_reports_a_regression_with_a_remediation(
    client: TestClient, users: Users, world: World
) -> None:
    eid = world.engagement_id
    _post(client, users, eid, SIGNINS)
    _post(client, users, eid, _without("ipAddress"))
    r = client.post(f"/engagements/{eid}/debriefs", headers=users.headers("lead"))
    assert r.status_code == 201, r.text
    body = r.json()
    title = "Detection readiness regressed since the previous Test Fire"
    finding = next(f for f in body["report"]["findings"] if f["title"] == title)
    assert finding["severity"] == "medium" and any("IPAddress" in e for e in finding["evidence"])
    assert any(finding["id"] in x["addresses"] for x in body["report"]["remediation"])
    assert title in body["markdown"]


def test_a_regression_is_audited_for_the_siem(
    client: TestClient, users: Users, world: World, session: Any
) -> None:
    """Audit streaming ships every audit event, so a regressed run alerts the client's SIEM."""
    from sqlmodel import select

    from app.models.audit import AuditEvent

    eid = world.engagement_id

    def regressions() -> list[AuditEvent]:
        session.expire_all()
        return list(
            session.exec(
                select(AuditEvent).where(
                    AuditEvent.engagement_id == eid, AuditEvent.action == "testfire.regressed"
                )
            )
        )

    first = _post(client, users, eid, SIGNINS)["run"]["id"]
    _post(client, users, eid, SIGNINS)
    assert regressions() == []  # stable runs stay quiet
    second = _post(client, users, eid, _without("ipAddress"))["run"]["id"]
    events = regressions()
    assert len(events) == 1
    payload = events[0].payload_json
    assert payload["run_id"] == second and payload["compared_to_run_id"] != first
    assert {c["detection_id"] for c in payload["changes"]} >= {"det-password-spray"}
    text = json.dumps(payload)
    assert "@" not in text  # ids and verdicts only, no users
    _post(client, users, eid, SIGNINS)  # recovered: no new alert
    assert len(regressions()) == 1
