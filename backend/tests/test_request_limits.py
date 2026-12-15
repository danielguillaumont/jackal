"""Request body-size limit and list pagination caps (SECURITY_REVIEW §5)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.core import audit
from tests.conftest import Users, World


def test_oversized_request_body_is_rejected(client: TestClient) -> None:
    big = "x" * (1024 * 1024 + 1024)  # just over the 1 MiB default
    r = client.post("/auth/login", json={"email": "a@b.test", "password": big})
    assert r.status_code == 413
    assert r.json()["detail"] == "request_too_large"


def test_normal_request_body_is_accepted(client: TestClient, users: Users) -> None:
    r = client.post("/auth/login", json={"email": "operator@jackal.test", "password": "password"})
    assert r.status_code == 200


def test_audit_page_is_capped(
    client: TestClient, users: Users, world: World, session, monkeypatch  # type: ignore[no-untyped-def]
) -> None:
    monkeypatch.setenv("JACKAL_MAX_PAGE_SIZE", "2")
    # Even asking for a huge page returns at most the configured cap.
    events = audit.list_events(session, world.engagement_id, limit=10_000)
    assert len(events) == 2
    # And the API clamps too.
    api = client.get(
        f"/engagements/{world.engagement_id}/audit?limit=10000", headers=users.headers("lead")
    ).json()
    assert len(api) == 2


def test_audit_offset_pages(
    client: TestClient, users: Users, world: World, session  # type: ignore[no-untyped-def]
) -> None:
    all_events = audit.list_events(session, world.engagement_id, limit=500)
    assert len(all_events) >= 4
    page2 = audit.list_events(session, world.engagement_id, limit=2, offset=2)
    assert [e.id for e in page2] == [e.id for e in all_events[2:4]]
