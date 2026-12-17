"""Scoped API tokens: what a CI job or SIEM can do with one, and everything it can't."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.core import api_tokens
from app.core.clock import utcnow
from app.core.security import create_access_token
from app.main import ROUTERS
from app.models.api_token import ApiToken
from app.models.audit import AuditEvent
from tests.conftest import Users, World

SAMPLE = Path(__file__).resolve().parents[2] / "fixtures" / "testfire" / "graph_signins.json"


def _mint(client: TestClient, users: Users, who: str = "operator", **body: Any) -> Any:
    payload = {"name": "ci", "scopes": ["testfire:write", "testfire:read"], **body}
    return client.post("/auth/tokens", json=payload, headers=users.headers(who))


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _upload(client: TestClient, token: str, eid: int) -> Any:
    return client.post(
        f"/bianca/engagements/{eid}/test-fire",
        content=SAMPLE.read_bytes(),
        headers={**_bearer(token), "Content-Type": "application/octet-stream"},
    )


def _reason(resp: Any) -> str:
    return str(resp.json()["detail"]["reason"])


# --- what a token can do -----------------------------------------------------------------------


def test_ci_token_uploads_a_test_fire_and_reads_it_back(
    client: TestClient, users: Users, world: World
) -> None:
    created = _mint(client, users, engagement_id=world.engagement_id)
    assert created.status_code == 201, created.text
    token = created.json()["token"]
    assert token.startswith("jkl_")
    up = _upload(client, token, world.engagement_id)
    assert up.status_code == 201, up.text
    runs = client.get(
        f"/bianca/engagements/{world.engagement_id}/test-fire", headers=_bearer(token)
    )
    assert runs.status_code == 200 and len(runs.json()) == 1


def test_only_a_hash_of_the_secret_is_stored(
    client: TestClient, users: Users, session: Session
) -> None:
    token = _mint(client, users).json()["token"]
    row = session.exec(select(ApiToken)).one()
    secret = token.split("_", 2)[2]
    assert secret not in row.secret_sha256 and len(row.secret_sha256) == 64
    listed = client.get("/auth/tokens", headers=users.headers("operator")).json()
    assert "token" not in listed[0] and listed[0]["prefix"] == f"jkl_{row.key_id}"


# --- what it can't -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/auth/me"),
        ("GET", "/engagements"),
        ("POST", "/auth/tokens"),  # a token can't mint tokens
        ("POST", "/auth/logout"),
    ],
)
def test_a_token_only_reaches_allowlisted_routes(
    client: TestClient, users: Users, method: str, path: str
) -> None:
    token = _mint(client, users).json()["token"]
    resp = client.request(method, path, headers=_bearer(token), json={})
    assert resp.status_code == 403 and _reason(resp) == "token_route_not_allowed"


def test_a_token_needs_the_routes_scope(client: TestClient, users: Users, world: World) -> None:
    token = _mint(client, users, scopes=["testfire:read"]).json()["token"]
    resp = _upload(client, token, world.engagement_id)
    assert resp.status_code == 403 and _reason(resp) == "insufficient_scope"


def test_an_engagement_bound_token_is_refused_elsewhere(
    client: TestClient, users: Users, world: World
) -> None:
    other = client.post(
        "/engagements", json={"name": "Other", "client_name": "Else"}, headers=users.headers("lead")
    ).json()["id"]
    token = _mint(client, users, "lead", engagement_id=world.engagement_id).json()["token"]
    resp = _upload(client, token, other)
    assert resp.status_code == 403 and _reason(resp) == "token_engagement_mismatch"


def test_membership_still_applies(client: TestClient, users: Users) -> None:
    other = client.post(
        "/engagements", json={"name": "Other", "client_name": "Else"}, headers=users.headers("lead")
    ).json()["id"]
    token = _mint(client, users).json()["token"]  # operator, not a member of `other`
    assert _upload(client, token, other).status_code == 403


def test_scopes_can_not_exceed_the_owners_role(client: TestClient, users: Users) -> None:
    resp = _mint(client, users, "observer")
    assert resp.status_code == 403 and _reason(resp) == "scope_beyond_role"
    assert _mint(client, users, "observer", scopes=["audit:read"]).status_code == 201


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ({"scopes": ["campaign:launch"]}, "unknown_scope"),
        ({"ttl_days": 0}, "ttl_out_of_range"),
        ({"ttl_days": api_tokens.MAX_TTL_DAYS + 1}, "ttl_out_of_range"),
    ],
)
def test_bad_token_requests_are_refused(
    client: TestClient, users: Users, body: dict[str, Any], reason: str
) -> None:
    resp = _mint(client, users, **body)
    assert resp.status_code == 422 and _reason(resp) == reason


def test_minting_needs_a_recent_sign_in(client: TestClient, users: Users) -> None:
    assert users.operator.id is not None
    stale = create_access_token(
        users.operator.id, "operator", auth_time=int((utcnow() - timedelta(hours=2)).timestamp())
    )
    resp = client.post(
        "/auth/tokens", json={"name": "x", "scopes": ["testfire:read"]}, headers=_bearer(stale)
    )
    assert resp.status_code == 403 and _reason(resp) == "step_up_required"


def test_expired_revoked_and_forged_tokens_are_refused(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    eid = world.engagement_id
    token = _mint(client, users, engagement_id=eid).json()["token"]
    forged = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    assert _reason(_upload(client, forged, eid)) == "invalid_token"
    assert _reason(_upload(client, "jkl_nothing", eid)) == "invalid_token"

    row = session.exec(select(ApiToken)).one()
    row.expires_at = utcnow() - timedelta(seconds=1)
    session.add(row)
    session.commit()
    assert _reason(_upload(client, token, eid)) == "token_expired"

    fresh = _mint(client, users, engagement_id=eid).json()
    revoked = client.delete(f"/auth/tokens/{fresh['id']}", headers=users.headers("operator"))
    assert revoked.status_code == 200 and revoked.json()["revoked_at"]
    assert _reason(_upload(client, fresh["token"], eid)) == "token_revoked"
    actions = [e.action for e in session.exec(select(AuditEvent)).all()]
    assert "token.created" in actions and "token.revoked" in actions


def test_a_disabled_owner_disables_their_tokens(
    client: TestClient, users: Users, world: World
) -> None:
    token = _mint(client, users).json()["token"]
    assert users.operator.id is not None
    client.post(
        f"/auth/users/{users.operator.id}/account-state",
        json={"active": False},
        headers=users.headers("lead"),
    )
    resp = _upload(client, token, world.engagement_id)
    assert resp.status_code == 403 and _reason(resp) == "account_disabled"


def test_others_tokens_are_hidden_except_from_a_lead(client: TestClient, users: Users) -> None:
    made = _mint(client, users).json()
    assert client.get("/auth/tokens", headers=users.headers("observer")).json() == []
    assert (
        client.delete(f"/auth/tokens/{made['id']}", headers=users.headers("observer")).status_code
        == 404
    )
    lead_view = client.get("/auth/tokens", headers=users.headers("lead")).json()
    assert [t["id"] for t in lead_view] == [made["id"]]


# --- the allowlist itself ----------------------------------------------------------------------


def _routes() -> dict[tuple[str, str], APIRoute]:
    out: dict[tuple[str, str], APIRoute] = {}
    for module in ROUTERS:
        for route in module.router.routes:
            if isinstance(route, APIRoute):
                for method in route.methods:
                    out[(method, route.path)] = route
    return out


def test_every_allowlisted_route_exists_and_names_a_real_scope() -> None:
    routes = _routes()
    for key, scope in api_tokens.TOKEN_ROUTES.items():
        assert key in routes, key
        assert scope in api_tokens.SCOPES, scope


def test_no_allowlisted_route_acts_on_a_target_or_needs_step_up() -> None:
    # A token is for automation around an engagement, never for operating it: nothing that the
    # authorization gate guards (safety invariant §2.4), and nothing that demands a fresh sign-in.
    routes = _routes()
    for key in api_tokens.TOKEN_ROUTES:
        route = routes[key]
        assert not (route.openapi_extra or {}).get("x-jackal-operational"), key
        names = {d.call.__name__ for d in route.dependant.dependencies if d.call}
        assert "require_recent_auth" not in names, key


def test_the_step_up_check_above_can_see_step_up() -> None:
    # Positive control, so the previous test can't pass by inspecting the wrong thing.
    route = _routes()[("POST", "/auth/users/{user_id}/account-state")]
    names = {d.call.__name__ for d in route.dependant.dependencies if d.call}
    assert "require_recent_auth" in names
