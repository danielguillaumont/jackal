"""CLAUDE.md §2.1 invariant: no credential capture, anywhere. Must stay green.

Two guarantees:
(a) no API route accepts or persists a submitted credential, and
(b) no generated landing/training page contains a password or credential input.
"""

from __future__ import annotations

import re

from fastapi.testclient import TestClient

from app.models.campaign import SimEvent
from app.modules.norman import training
from tests.conftest import Users, World
from tests.norman_helpers import assemble, launch_ok

CREDENTIAL_WORDS = re.compile(
    r"password|passwd|credential|secret|otp|mfa_code|cvv|\bpin\b", re.IGNORECASE
)

# The ONLY route allowed to receive a password: Jackal's own operator sign-in. It checks the value
# against a stored PBKDF2 hash and never persists it. It is not part of any simulation; a
# simulated recipient never reaches it. Nothing else may be added here, and no simulation route
# may ever be (see `test_exemption_is_not_a_simulation_route`).
PLATFORM_AUTH_EXEMPTIONS = {"POST /auth/login"}
SIMULATION_PREFIXES = ("/norman", "/bianca", "/targets", "/gate")


def _credential_fields_by_route(spec: dict) -> dict[str, set[str]]:
    def field_names(schema: dict, seen: set[str]) -> set[str]:
        names: set[str] = set()
        ref = schema.get("$ref")
        if ref:
            key = ref.split("/")[-1]
            if key in seen:
                return names
            seen.add(key)
            return field_names(spec["components"]["schemas"].get(key, {}), seen)
        names.update(schema.get("properties", {}).keys())
        for sub in schema.get("properties", {}).values():
            names |= field_names(sub, seen)
        for comb in ("anyOf", "allOf", "oneOf"):
            for sub in schema.get(comb, []):
                names |= field_names(sub, seen)
        if "items" in schema:
            names |= field_names(schema["items"], seen)
        return names

    found: dict[str, set[str]] = {}
    for path, ops in spec["paths"].items():
        for method, op in ops.items():
            body = op.get("requestBody")
            if not body:
                continue
            for media in body.get("content", {}).values():
                names = field_names(media.get("schema", {}), set())
                bad = {n for n in names if CREDENTIAL_WORDS.search(n)}
                if bad:
                    found[f"{method.upper()} {path}"] = bad
    return found


def test_exemption_is_not_a_simulation_route() -> None:
    for route in PLATFORM_AUTH_EXEMPTIONS:
        path = route.split(" ", 1)[1]
        assert not path.startswith(SIMULATION_PREFIXES), f"{route} must never be exempted"


def test_platform_login_does_not_persist_the_submitted_password(
    client: TestClient, users: Users, session  # type: ignore[no-untyped-def]
) -> None:
    from sqlmodel import select

    from app.models.user import User

    client.post("/auth/login", json={"email": "lead@jackal.test", "password": "password"})
    for u in session.exec(select(User)).all():
        assert "password" not in u.hashed_password
        assert u.hashed_password.startswith("pbkdf2_sha256$")


def test_no_route_accepts_a_submitted_credential(client: TestClient) -> None:
    """Inspect every request body schema in the OpenAPI spec for credential-like fields."""
    spec = client.get("/openapi.json").json()
    found = _credential_fields_by_route(spec)
    # The exemption must still exist exactly as declared (so it can't silently drift).
    assert set(found) >= PLATFORM_AUTH_EXEMPTIONS
    offenders = {r: f for r, f in found.items() if r not in PLATFORM_AUTH_EXEMPTIONS}
    assert not offenders, f"request bodies expose credential-like fields: {offenders}"


def test_sim_event_model_only_records_stage() -> None:
    # The simulation record has no column for submitted data — only which stage was reached.
    cols = set(SimEvent.model_fields)
    assert cols == {"id", "campaign_id", "recipient_ref", "event_type", "created_at"}


def test_training_renderer_rejects_capture_constructs() -> None:
    import pytest

    for bad in (
        '<form action="/x"><input name="user"></form>',
        '<input type="password">',
        "Please enter your credential here",
        "<textarea></textarea>",
    ):
        with pytest.raises(training.CredentialCaptureError):
            training.assert_no_capture(bad)


def test_generated_training_page_has_no_inputs(
    client: TestClient, users: Users, world: World
) -> None:
    cid = assemble(client, users, world, channel="email")
    launch_ok(client, users, world, cid)
    token = client.get(f"/norman/campaigns/{cid}", headers=users.headers("lead")).json()[
        "landing_token"
    ]

    html = client.get(f"/norman/training/{token}").text
    assert client.get(f"/norman/training/{token}").status_code == 200
    low = html.lower()
    assert "<form" not in low
    assert "<input" not in low
    assert "<textarea" not in low
    assert 'type="password"' not in low
    assert "password" not in low
    # It is a real, served awareness page.
    assert "simulated" in low


def test_landing_descriptor_declares_no_inputs(
    client: TestClient, users: Users, world: World
) -> None:
    cid = assemble(client, users, world, channel="email")
    page = client.get(f"/norman/campaigns/{cid}/landing", headers=users.headers("operator")).json()
    assert page["has_input_fields"] is False


def test_rendered_pretext_declares_no_capture(
    client: TestClient, users: Users, world: World
) -> None:
    cid = assemble(client, users, world, channel="email")
    r = client.post(f"/norman/campaigns/{cid}/preview", json={}, headers=users.headers("operator"))
    body = r.json()
    assert body["collects_credentials"] is False
    assert body["training_url"].startswith("/api/norman/training/")
    assert "password" not in body["body"].lower()
