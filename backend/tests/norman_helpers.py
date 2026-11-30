"""Shared helpers for Norman tests."""

from __future__ import annotations

from fastapi.testclient import TestClient
from httpx import Response

from tests.conftest import Users, World

EMAIL_PRETEXT = "Supplier onboarding — document review"
VOICE_PRETEXT = "Vishing practice — supplier payment query"


def seed_pretexts(client: TestClient) -> None:
    """Ensure the built-in templates exist in the test DB (loaded from fixtures)."""
    from app.core.db import get_session
    from app.modules.norman import service

    # Use the same overridden session factory the test client uses.
    gen = client.app.dependency_overrides[get_session]()  # type: ignore[attr-defined]
    session = next(gen)
    try:
        service.seed_builtin_pretexts(session)
    finally:
        gen.close()


def pretext_id(client: TestClient, users: Users, title: str) -> int:
    seed_pretexts(client)
    pretexts = client.get("/norman/pretexts", headers=users.headers("operator")).json()
    return next(p["id"] for p in pretexts if p["title"] == title)


def assemble(
    client: TestClient,
    users: Users,
    world: World,
    *,
    channel: str = "email",
    title: str | None = None,
    recipients: list[int] | None = None,
    persona_id: int | None = None,
) -> int:
    title = title or (EMAIL_PRETEXT if channel == "email" else VOICE_PRETEXT)
    pid = pretext_id(client, users, title)
    body = {
        "name": f"Campaign {channel}",
        "channel": channel,
        "pretext_id": pid,
        "persona_id": persona_id,
        "recipient_target_ids": recipients if recipients is not None else [world.in_scope_id],
    }
    r = client.post(
        f"/norman/engagements/{world.engagement_id}/campaigns",
        json=body,
        headers=users.headers("operator"),
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


def launch_ok(client: TestClient, users: Users, world: World, campaign_id: int) -> Response:
    r = client.post(f"/norman/campaigns/{campaign_id}/launch", headers=users.headers("operator"))
    assert r.status_code == 200, r.text
    return r


def advance(client: TestClient, users: Users, campaign_id: int, ref: str, event: str) -> Response:
    return client.post(
        f"/norman/campaigns/{campaign_id}/advance",
        json={"recipient_ref": ref, "event_type": event},
        headers=users.headers("operator"),
    )
