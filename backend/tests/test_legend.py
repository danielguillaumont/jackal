"""The Legend: invented personas, the consistency linter, pairing, and retirement."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import Users, World

FORMAL_PERSONA = {
    "name": "Hugo Marchetti",
    "cover_role": "Procurement Auditor",
    "cover_org": "Lattice Pay",
    "backstory": "External auditor reconciling freight-payment records.",
    "facts": {"location": "Port Ardent", "team": "Audit"},
    "writing_style": {
        "formality": "formal",
        "greeting": "Good afternoon",
        "sign_off": "Kind regards",
        "signature_phrases": ["for your records"],
        "forbidden_phrases": ["urgent gift card"],
        "spelling": "british",
        "uses_emoji": False,
        "max_sentence_words": 30,
    },
    "voice_tone": {"pace": "measured", "register_desc": "polite, precise"},
    "accounts": [{"platform": "email", "handle": "h.marchetti@latticepay.example"}],
    "fictional_attestation": True,
}


def make_persona(client: TestClient, users: Users, eid: int, **overrides: object) -> dict:
    body = {**FORMAL_PERSONA, **overrides}
    r = client.post(f"/engagements/{eid}/personas", json=body, headers=users.headers("operator"))
    assert r.status_code == 201, r.text
    return r.json()


def test_create_persona_requires_fictional_attestation(
    client: TestClient, users: Users, world: World
) -> None:
    body = {**FORMAL_PERSONA, "fictional_attestation": False}
    r = client.post(
        f"/engagements/{world.engagement_id}/personas",
        json=body,
        headers=users.headers("operator"),
    )
    assert r.status_code == 422
    assert r.json()["detail"]["reason"] == "fictional_attestation_required"


def test_persona_input_forbids_unknown_fields(
    client: TestClient, users: Users, world: World
) -> None:
    # §2.3: there is no import path for a real identity. Attempting to smuggle one in is rejected
    # by the closed schema rather than silently stored.
    for sneaky in (
        "real_person",
        "import_source",
        "cloned_from",
        "photo_url",
        "real_name",
    ):
        body = {**FORMAL_PERSONA, sneaky: "Somebody Real"}
        r = client.post(
            f"/engagements/{world.engagement_id}/personas",
            json=body,
            headers=users.headers("operator"),
        )
        assert r.status_code == 422, f"{sneaky} should be rejected by the closed schema"


def test_linter_flags_injected_inconsistency(
    client: TestClient, users: Users, world: World
) -> None:
    p = make_persona(client, users, world.engagement_id)
    # A draft that breaks the declared formal/British/no-emoji profile and misses the sign-off.
    draft = "hey there! just wanna say we should organize this asap 🎯"
    r = client.post(
        f"/personas/{p['id']}/lint",
        json={"message": draft},
        headers=users.headers("operator"),
    )
    assert r.status_code == 200, r.text
    result = r.json()
    rules = {i["rule"] for i in result["issues"]}
    assert "formality" in rules  # "hey", "wanna"
    assert "spelling" in rules  # "organize" is American
    assert "emoji" in rules
    assert "sign_off" in rules
    assert result["consistent"] is False  # at least one error-severity issue


def test_linter_passes_a_consistent_draft(client: TestClient, users: Users, world: World) -> None:
    p = make_persona(client, users, world.engagement_id)
    draft = "Good afternoon. Please find the reconciliation for your records. Kind regards"
    r = client.post(
        f"/personas/{p['id']}/lint",
        json={"message": draft},
        headers=users.headers("operator"),
    )
    result = r.json()
    assert result["consistent"] is True
    assert all(i["severity"] != "error" for i in result["issues"])


def test_linter_flags_forbidden_phrase_and_wrong_org(
    client: TestClient, users: Users, world: World
) -> None:
    p = make_persona(client, users, world.engagement_id)
    draft = (
        "Good afternoon. Here at Totally Different Corp we need an urgent gift card. Kind regards"
    )
    r = client.post(
        f"/personas/{p['id']}/lint",
        json={"message": draft},
        headers=users.headers("operator"),
    )
    rules = {i["rule"] for i in r.json()["issues"]}
    assert "forbidden_phrase" in rules
    assert "claimed_org" in rules


def test_pairing_and_good_cop_bad_cop(client: TestClient, users: Users, world: World) -> None:
    a = make_persona(client, users, world.engagement_id, name="Alpha One")
    b = make_persona(client, users, world.engagement_id, name="Beta Two")
    r = client.post(
        f"/personas/{a['id']}/pair",
        json={"partner_id": b["id"], "role": "good_cop"},
        headers=users.headers("operator"),
    )
    assert r.status_code == 200
    assert r.json()["pair_role"] == "good_cop"
    partner = client.get(f"/personas/{b['id']}", headers=users.headers("lead")).json()
    assert partner["paired_persona_id"] == a["id"]
    assert partner["pair_role"] == "bad_cop"


def test_retirement_scrubs_accounts_and_unpairs(
    client: TestClient, users: Users, world: World
) -> None:
    a = make_persona(client, users, world.engagement_id, name="Alpha One")
    b = make_persona(client, users, world.engagement_id, name="Beta Two")
    client.post(
        f"/personas/{a['id']}/pair",
        json={"partner_id": b["id"]},
        headers=users.headers("operator"),
    )
    r = client.post(f"/personas/{a['id']}/retire", headers=users.headers("operator"))
    assert r.status_code == 200
    retired = r.json()
    assert retired["status"] == "retired"
    assert retired["paired_persona_id"] is None
    assert all(acc["handle"] == "[scrubbed]" for acc in retired["accounts"])
    # Partner is detached too.
    partner = client.get(f"/personas/{b['id']}", headers=users.headers("lead")).json()
    assert partner["paired_persona_id"] is None


def test_retired_persona_cannot_be_reretired_or_repaired(
    client: TestClient, users: Users, world: World
) -> None:
    a = make_persona(client, users, world.engagement_id, name="Alpha One")
    b = make_persona(client, users, world.engagement_id, name="Beta Two")
    client.post(f"/personas/{a['id']}/retire", headers=users.headers("operator"))
    assert (
        client.post(f"/personas/{a['id']}/retire", headers=users.headers("operator")).status_code
        == 409
    )
    r = client.post(
        f"/personas/{b['id']}/pair",
        json={"partner_id": a["id"]},
        headers=users.headers("operator"),
    )
    assert r.status_code == 409


def test_ensure_active_for_campaign_rejects_retired(
    client: TestClient, users: Users, world: World, session
) -> None:
    import pytest
    from fastapi import HTTPException

    from app.modules.legend import service

    a = make_persona(client, users, world.engagement_id, name="Alpha One")
    client.post(f"/personas/{a['id']}/retire", headers=users.headers("operator"))
    with pytest.raises(HTTPException) as exc:
        service.ensure_active_for_campaign(session, a["id"])
    assert exc.value.status_code == 409


def test_observer_cannot_create_persona(client: TestClient, users: Users, world: World) -> None:
    r = client.post(
        f"/engagements/{world.engagement_id}/personas",
        json=FORMAL_PERSONA,
        headers=users.headers("observer"),
    )
    assert r.status_code == 403


def test_persona_actions_are_audited(client: TestClient, users: Users, world: World) -> None:
    p = make_persona(client, users, world.engagement_id)
    client.post(
        f"/personas/{p['id']}/lint",
        json={"message": "hi"},
        headers=users.headers("operator"),
    )
    actions = [
        e["action"]
        for e in client.get(
            f"/engagements/{world.engagement_id}/audit", headers=users.headers("lead")
        ).json()
    ]
    assert "persona.created" in actions
    assert "persona.linted" in actions
