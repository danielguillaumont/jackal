"""§2.3 invariant: personas are fictional. There is no real-identity import path.

These tests assert, structurally, that the Legend module has no field or route through which a
real person's identity could be ingested, and that creating a persona requires an explicit
fictional attestation.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.modules.legend.schemas import PersonaCreate


def test_persona_schema_has_no_real_identity_fields() -> None:
    fields = set(PersonaCreate.model_fields)
    forbidden = {
        "real_name",
        "real_person",
        "real_identity",
        "import_source",
        "import_url",
        "cloned_from",
        "source_person",
        "photo",
        "photo_url",
        "face",
        "voice_sample",
        "linkedin",
        "ssn",
        "passport",
    }
    assert (
        fields & forbidden == set()
    ), f"persona input exposes real-identity fields: {fields & forbidden}"


def test_persona_schema_is_closed() -> None:
    # extra="forbid": unknown keys are rejected, so no real-identity payload can be smuggled in.
    assert PersonaCreate.model_config.get("extra") == "forbid"


def test_no_persona_import_route_exists(client: TestClient) -> None:
    paths = client.get("/openapi.json").json()["paths"]
    for path in paths:
        lowered = path.lower()
        assert not (
            "persona" in lowered and ("import" in lowered or "clone" in lowered)
        ), f"unexpected persona import/clone route: {path}"


def test_creation_requires_explicit_fictional_attestation() -> None:
    # The attestation is required (no default), so a persona cannot be created without asserting
    # it is invented.
    assert PersonaCreate.model_fields["fictional_attestation"].is_required()
