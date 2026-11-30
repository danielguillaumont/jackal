"""CLAUDE.md §2 invariant tests. These must stay green at all times.

§2.4/§2.5 — every operational route is authorization-gated and audited. Each operational route
is marked with `x-jackal-operational` in its OpenAPI extras. Every marked route must have a case
in `OPERATIONAL_CASES` below that proves (a) an out-of-scope call is refused with 403 and the
refusal is audited, and (b) an in-scope call succeeds and appends an audit event. Adding an
operational route without adding a case here fails `test_every_operational_route_has_a_case`.

A case may have a `prepare` step (e.g. assembling a campaign) that runs before the audit
snapshot, so only the operational call itself is measured.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest
from fastapi.testclient import TestClient
from httpx import Response

from tests.conftest import Users, World

Prepare = Callable[[TestClient, Users, World, int], Any]
Call = Callable[[TestClient, Users, World, int, Any], Response]


@dataclass
class OpCase:
    call: Call  # (client, users, world, target_id, prepared) -> response
    prepare: Prepare | None = None


def _gate_check(c: TestClient, u: Users, w: World, target_id: int, _: Any) -> Response:
    return c.post(
        "/gate/check",
        json={"target_id": target_id, "channel": "email"},
        headers=u.headers("operator"),
    )


def _osint_collect(c: TestClient, u: Users, w: World, target_id: int, _: Any) -> Response:
    return c.post(f"/targets/{target_id}/collect", headers=u.headers("operator"))


def _assemble_campaign(c: TestClient, u: Users, w: World, target_id: int) -> int:
    from tests.norman_helpers import assemble

    return assemble(c, u, w, channel="email", recipients=[target_id])


def _campaign_launch(c: TestClient, u: Users, w: World, target_id: int, cid: int) -> Response:
    return c.post(f"/norman/campaigns/{cid}/launch", headers=u.headers("operator"))


def _chain_run(c: TestClient, u: Users, w: World, target_id: int, _: Any) -> Response:
    return c.post(
        "/killchain/chains/chain-aitm/run",
        json={"target_id": target_id},
        headers=u.headers("operator"),
    )


def _add_agent(c: TestClient, u: Users, w: World, target_id: int) -> int:
    """A bundled AI-agent target under its own `ai_agent` commission. The in-scope case runs the
    harness against it; the out-of-scope case still targets the world's out-of-scope person."""
    from app.core.clock import utcnow
    from tests.conftest import Clock
    from tests.m9_helpers import add_agent

    return add_agent(c, u, w, Clock(utcnow()))


def _mirage_run(c: TestClient, u: Users, w: World, target_id: int, agent_id: int) -> Response:
    tid = agent_id if target_id == w.in_scope_id else target_id
    return c.post("/mirage/runs", json={"target_id": tid}, headers=u.headers("operator"))


def _sniper_plan(c: TestClient, u: Users, w: World, target_id: int, _: Any) -> Response:
    return c.post(f"/sniper/targets/{target_id}/plan", headers=u.headers("operator"))


def _assist_draft(c: TestClient, u: Users, w: World, target_id: int, _: Any) -> Response:
    return c.post(
        f"/assist/targets/{target_id}/draft",
        json={"task": "osint_summary"},
        headers=u.headers("operator"),
    )


OPERATIONAL_CASES: dict[tuple[str, str], OpCase] = {
    ("post", "/gate/check"): OpCase(_gate_check),
    ("post", "/targets/{target_id}/collect"): OpCase(_osint_collect),
    ("post", "/norman/campaigns/{campaign_id}/launch"): OpCase(
        _campaign_launch, prepare=_assemble_campaign
    ),
    ("post", "/killchain/chains/{chain_id}/run"): OpCase(_chain_run),
    ("post", "/mirage/runs"): OpCase(_mirage_run, prepare=_add_agent),
    ("post", "/sniper/targets/{target_id}/plan"): OpCase(_sniper_plan),
    ("post", "/assist/targets/{target_id}/draft"): OpCase(_assist_draft),
}


def operational_routes(client: TestClient) -> set[tuple[str, str]]:
    found = set()
    for path, ops in client.get("/openapi.json").json()["paths"].items():
        for method, op in ops.items():
            if op.get("x-jackal-operational"):
                found.add((method, path))
    return found


def test_every_operational_route_has_a_case(client: TestClient) -> None:
    routes = operational_routes(client)
    assert routes, "expected at least one operational route"
    missing = routes - set(OPERATIONAL_CASES)
    assert not missing, f"operational routes without gate/audit invariant coverage: {missing}"


def _audit_ids(client: TestClient, users: Users, world: World) -> list[int]:
    events = client.get(
        f"/engagements/{world.engagement_id}/audit", headers=users.headers("lead")
    ).json()
    return [e["id"] for e in events]


def _run(
    case: OpCase, client: TestClient, users: Users, world: World, target_id: int
) -> tuple[set[int], Response]:
    prepared = case.prepare(client, users, world, target_id) if case.prepare else None
    before = set(_audit_ids(client, users, world))
    return before, case.call(client, users, world, target_id, prepared)


@pytest.mark.parametrize("key", sorted(OPERATIONAL_CASES), ids=lambda k: f"{k[0]} {k[1]}")
def test_operational_route_refuses_out_of_scope_and_audits(
    key: tuple[str, str], client: TestClient, users: Users, world: World
) -> None:
    before, r = _run(OPERATIONAL_CASES[key], client, users, world, world.out_of_scope_id)
    assert r.status_code == 403, r.text
    assert r.json()["detail"]["reason"] == "out_of_scope_target"
    events = client.get(
        f"/engagements/{world.engagement_id}/audit", headers=users.headers("lead")
    ).json()
    new = [e for e in events if e["id"] not in before]
    assert [e["action"] for e in new] == ["gate.refused"]


@pytest.mark.parametrize("key", sorted(OPERATIONAL_CASES), ids=lambda k: f"{k[0]} {k[1]}")
def test_operational_route_in_scope_is_audited(
    key: tuple[str, str], client: TestClient, users: Users, world: World
) -> None:
    before, r = _run(OPERATIONAL_CASES[key], client, users, world, world.in_scope_id)
    assert r.status_code < 300, r.text
    after = set(_audit_ids(client, users, world))
    assert after - before, "operational action did not append an audit event"
    report = client.get(
        f"/engagements/{world.engagement_id}/audit/verify",
        headers=users.headers("lead"),
    ).json()
    assert report["valid"] is True
