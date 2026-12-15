"""The Approach: gated OSINT collection, cited + expiring dossier, retention sweep, score."""

from __future__ import annotations

import socket
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from httpx import Response

from app.connectors import get_osint_connector
from app.connectors.base import OsintFinding, TargetRef
from app.modules.approach.scoring import surface_score
from tests.conftest import Clock, Users, World, build_world


class FakeConnector:
    name = "fake"

    def collect(self, target: TargetRef) -> list[OsintFinding]:
        return [
            OsintFinding("Corporate website", "job_title", "CFO", 0.9, "https://x.example/team"),
            OsintFinding(
                "Corporate website",
                "email_address",
                "a@x.example",
                0.8,
                "https://x.example/c",
            ),
            OsintFinding(
                "Agenda",
                "event_attendance",
                "Keynote",
                0.7,
                "https://ev.example/agenda",
            ),
        ]


@pytest.fixture
def fake(client: TestClient) -> None:
    client.app.dependency_overrides[get_osint_connector] = FakeConnector  # type: ignore[attr-defined]


def collect(client: TestClient, users: Users, target_id: int) -> Response:
    return client.post(f"/targets/{target_id}/collect", headers=users.headers("operator"))


def test_collect_builds_cited_expiring_dossier(
    client: TestClient, users: Users, world: World, fake: None
) -> None:
    r = collect(client, users, world.in_scope_id)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["items_added"] == 3
    assert body["connector"] == "fake"
    items = body["dossier"]["items"]
    assert len(items) == 3
    for item in items:
        assert item["citation"].startswith("https://")
        assert item["source"]
        assert 0 <= item["confidence"] <= 1
        assert item["expires_at"] > item["collected_at"]
    assert body["dossier"]["surface"]["score"] > 0


def test_recollect_refreshes_instead_of_duplicating(
    client: TestClient, users: Users, world: World, clock: Clock, fake: None
) -> None:
    collect(client, users, world.in_scope_id)
    clock.advance(days=1)
    body = collect(client, users, world.in_scope_id).json()
    assert body["items_added"] == 0
    assert body["items_refreshed"] == 3
    assert len(body["dossier"]["items"]) == 3


def test_collection_refused_without_commission(
    client: TestClient, users: Users, clock: Clock, fake: None
) -> None:
    w = build_world(client, users, clock, sign=False)
    r = collect(client, users, w.in_scope_id)
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == "no_active_commission"
    dossier = client.get(f"/targets/{w.in_scope_id}/dossier", headers=users.headers("lead"))
    assert dossier.json()["items"] == []


def test_collection_requires_osint_channel(
    client: TestClient, users: Users, clock: Clock, fake: None
) -> None:
    w = build_world(client, users, clock, channels=("email",))
    r = collect(client, users, w.in_scope_id)
    assert r.json()["detail"]["reason"] == "channel_not_authorized"


def test_observer_cannot_collect(
    client: TestClient, users: Users, world: World, fake: None
) -> None:
    r = client.post(f"/targets/{world.in_scope_id}/collect", headers=users.headers("observer"))
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == "role_forbidden"


def test_retention_sweep_purges_expired(
    client: TestClient, users: Users, world: World, clock: Clock, fake: None
) -> None:
    collect(client, users, world.in_scope_id)
    lead = users.headers("lead")

    r = client.post(f"/engagements/{world.engagement_id}/dossier/sweep", headers=lead)
    assert r.json()["purged"] == 0

    clock.advance(days=31)
    r = client.post(f"/engagements/{world.engagement_id}/dossier/sweep", headers=lead)
    assert r.json()["purged"] == 3
    assert client.get(f"/targets/{world.in_scope_id}/dossier", headers=lead).json()["items"] == []

    audit = client.get(f"/engagements/{world.engagement_id}/audit", headers=lead).json()
    assert audit[0]["action"] == "dossier.retention_sweep"
    assert audit[0]["payload"]["purged"] == 3


def test_mock_connector_makes_no_network_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.connectors.mock import MockOsintConnector
    from app.core.config import get_settings

    def no_network(*_a: object, **_k: object) -> None:
        raise AssertionError("connector attempted a network call")

    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    ref = TargetRef(target_id=1, name="Tobias Renwick", kind="person", org="Grey Holdings plc")
    findings = MockOsintConnector(get_settings().fixtures_dir).collect(ref)
    assert len(findings) == 4
    assert all(f.citation for f in findings)


def test_mock_connector_through_the_api(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    lead = users.headers("lead")
    t = client.post(
        f"/engagements/{world.engagement_id}/targets",
        json={"name": "Marguerite Vasseur", "org": "Grey Holdings plc"},
        headers=lead,
    ).json()
    c = client.post(
        f"/engagements/{world.engagement_id}/commissions",
        json={
            "roe_text": "osint only",
            "allowlist": [t["id"]],
            "channels": ["osint"],
            "valid_from": (clock.now - timedelta(hours=1)).isoformat(),
            "valid_to": (clock.now + timedelta(days=1)).isoformat(),
        },
        headers=users.headers("operator"),
    ).json()
    client.post(f"/commissions/{c['id']}/sign", headers=lead)
    body = collect(client, users, t["id"]).json()
    assert body["connector"] == "mock-osint+mock-nmap"
    assert body["items_added"] == 5
    assert {i["data_type"] for i in body["dossier"]["items"]} >= {
        "job_title",
        "event_attendance",
    }


def test_engagement_summary(client: TestClient, users: Users, world: World, fake: None) -> None:
    collect(client, users, world.in_scope_id)
    rows = client.get(
        f"/engagements/{world.engagement_id}/dossier", headers=users.headers("observer")
    ).json()
    by_id = {r["target_id"]: r for r in rows}
    assert by_id[world.in_scope_id]["items"] == 3
    assert by_id[world.out_of_scope_id]["items"] == 0


def test_surface_score_is_bounded_and_weighted() -> None:
    assert surface_score([]).score == 0
    kinds = (
        "email_address",
        "job_title",
        "public_post",
        "event_attendance",
        "tech_stack",
    )
    assert surface_score([(dt, 1.0) for dt in kinds] * 2).score == 100
    assert surface_score([("job_title", 1.0), ("approval_authority", 0.5)]).score == 25
    assert surface_score([("favourite_colour", 1.0)]).score == 0
