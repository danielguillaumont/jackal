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

# The ONLY route allowed to receive a password: Jackal's own operator sign-in (`app/api/auth.py`).
# It verifies the value against a stored Argon2id hash and never logs, audits, or persists it. It
# is not part of any simulation; a simulated recipient never reaches it. The set is pinned by
# `test_exemption_allowlist_is_exactly_login` so nothing else can ever be added.
PLATFORM_AUTH_EXEMPTIONS: frozenset[str] = frozenset({"POST /auth/login"})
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


def test_exemption_allowlist_is_exactly_login() -> None:
    # Pinned: widening this set is a deliberate, reviewed change to a §2 invariant — never casual.
    assert frozenset({"POST /auth/login"}) == PLATFORM_AUTH_EXEMPTIONS
    assert len(PLATFORM_AUTH_EXEMPTIONS) == 1


def test_exemption_is_not_a_simulation_route() -> None:
    for route in PLATFORM_AUTH_EXEMPTIONS:
        path = route.split(" ", 1)[1]
        assert not path.startswith(SIMULATION_PREFIXES), f"{route} must never be exempted"


DISTINCT_PASSWORD = "Unique-Canary-Passphrase-7f3a"


def _make_user(session, email: str, hashed: str):  # type: ignore[no-untyped-def]
    from app.models.enums import Role
    from app.models.user import User

    u = User(email=email, display_name="Canary", hashed_password=hashed, role=Role.operator)
    session.add(u)
    session.commit()
    session.refresh(u)
    return u


def test_platform_password_is_hashed_with_argon2id(
    client: TestClient, users: Users, session  # type: ignore[no-untyped-def]
) -> None:
    from sqlmodel import select

    from app.models.user import User

    client.post("/auth/login", json={"email": "lead@jackal.test", "password": "password"})
    for u in session.exec(select(User)).all():
        assert u.hashed_password.startswith("$argon2id$")
        assert "password" not in u.hashed_password


def test_legacy_hash_is_upgraded_to_argon2id_on_login(
    client: TestClient, session  # type: ignore[no-untyped-def]
) -> None:
    import base64
    import hashlib

    salt = b"0123456789abcdef"
    digest = hashlib.pbkdf2_hmac("sha256", DISTINCT_PASSWORD.encode(), salt, 1000)
    legacy = (
        f"pbkdf2_sha256$1000${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"
    )
    u = _make_user(session, "legacy@jackal.test", legacy)
    r = client.post(
        "/auth/login", json={"email": "legacy@jackal.test", "password": DISTINCT_PASSWORD}
    )
    assert r.status_code == 200
    session.refresh(u)
    assert u.hashed_password.startswith("$argon2id$")


def test_password_never_reaches_logs_or_audit(
    client: TestClient,
    users: Users,
    world: World,
    session,  # type: ignore[no-untyped-def]
    caplog,  # type: ignore[no-untyped-def]
) -> None:
    import logging

    from sqlmodel import select

    from app.core.security import hash_password
    from app.models.audit import AuditEvent

    _make_user(session, "canary@jackal.test", hash_password(DISTINCT_PASSWORD))
    caplog.set_level(logging.DEBUG)
    ok = client.post(
        "/auth/login", json={"email": "canary@jackal.test", "password": DISTINCT_PASSWORD}
    )
    bad = client.post("/auth/login", json={"email": "canary@jackal.test", "password": "wrong-x"})
    assert ok.status_code == 200 and bad.status_code == 401

    assert DISTINCT_PASSWORD not in caplog.text
    assert "wrong-x" not in caplog.text
    assert DISTINCT_PASSWORD not in ok.text  # not echoed back in the response
    for ev in session.exec(select(AuditEvent)).all():
        assert DISTINCT_PASSWORD not in str(ev.payload_json)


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
