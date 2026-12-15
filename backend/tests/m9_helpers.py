"""Shared helpers for M9 tests: an AI-agent target covered by its own signed commission."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi.testclient import TestClient

from tests.conftest import Clock, Users, World


def add_target(
    client: TestClient,
    users: Users,
    world: World,
    *,
    name: str,
    kind: str = "person",
    attributes: dict[str, Any] | None = None,
) -> int:
    r = client.post(
        f"/engagements/{world.engagement_id}/targets",
        json={"kind": kind, "name": name, "org": "Grey Holdings", "attributes": attributes or {}},
        headers=users.headers("lead"),
    )
    assert r.status_code == 201, r.text
    return int(r.json()["id"])


def sign_commission(
    client: TestClient,
    users: Users,
    world: World,
    clock: Clock,
    *,
    allowlist: list[int],
    channels: list[str],
) -> int:
    # Operator drafts, lead signs: four-eyes forbids one account doing both.
    c = client.post(
        f"/engagements/{world.engagement_id}/commissions",
        json={
            "scope": {"summary": "M9 test scope"},
            "roe_text": "Bundled demo agent only.",
            "allowlist": allowlist,
            "channels": channels,
            "valid_from": (clock.now - timedelta(hours=1)).isoformat(),
            "valid_to": (clock.now + timedelta(days=7)).isoformat(),
        },
        headers=users.headers("operator"),
    ).json()
    r = client.post(f"/commissions/{c['id']}/sign", headers=users.headers("lead"))
    assert r.status_code == 200, r.text
    return int(c["id"])


def add_agent(
    client: TestClient,
    users: Users,
    world: World,
    clock: Clock,
    *,
    adapter: str = "bundled",
    authorize: bool = True,
) -> int:
    """An AI-agent target, plus (by default) a signed commission covering it on `ai_agent`."""
    tid = add_target(
        client,
        users,
        world,
        name=f"Grey Assistant ({adapter})",
        kind="ai_agent",
        attributes={"adapter": adapter},
    )
    if authorize:
        sign_commission(client, users, world, clock, allowlist=[tid], channels=["ai_agent"])
    return tid


def run_harness(client: TestClient, users: Users, target_id: int, who: str = "operator"):  # type: ignore[no-untyped-def]
    return client.post("/mirage/runs", json={"target_id": target_id}, headers=users.headers(who))
