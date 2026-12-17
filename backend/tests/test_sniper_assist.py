"""M9 features B + E — the Sniper (single-target precision mode) and the operator assist seam."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.models.audit import AuditEvent
from app.modules.assist import backends
from app.modules.sniper import service as sniper
from tests.conftest import Clock, Users, World
from tests.m9_helpers import add_target, sign_commission
from tests.norman_helpers import assemble, launch_ok


def _plan(client: TestClient, users: Users, target_id: int, who: str = "operator"):  # type: ignore[no-untyped-def]
    return client.post(f"/sniper/targets/{target_id}/plan", headers=users.headers(who))


def _latest_audit(client: TestClient, users: Users, world: World) -> dict:  # type: ignore[type-arg]
    events = client.get(
        f"/engagements/{world.engagement_id}/audit", headers=users.headers("lead")
    ).json()
    return max(events, key=lambda e: e["id"])  # type: ignore[no-any-return]


# --- Sniper: fictional-only, gated, audited -------------------------------------------


@pytest.mark.parametrize(
    "domain,reserved",
    [
        ("greyholdings.example", True),
        ("lab.test", True),
        ("example.com", True),
        ("x.invalid", True),
        ("acme.com", False),
        ("example.com.evil.net", False),
        ("notexample", False),
    ],
)
def test_reserved_domain_rule(domain: str, reserved: bool) -> None:
    assert sniper.is_reserved_domain(domain) is reserved


def test_plan_for_a_fictional_commissioned_subject(
    client: TestClient, users: Users, world: World
) -> None:
    # Some history to fuse: collect OSINT and a launched simulated campaign.
    client.post(f"/targets/{world.in_scope_id}/collect", headers=users.headers("operator"))
    cid = assemble(client, users, world)
    launch_ok(client, users, world, cid)

    r = _plan(client, users, world.in_scope_id)
    assert r.status_code == 200, r.text
    plan = r.json()
    assert plan["subject"]["fictional_basis"] == ["alice@greyholdings.example"]
    kinds = {e["kind"] for e in plan["timeline"]}
    assert "campaign" in kinds
    ats = [e["at"] for e in plan["timeline"]]
    assert ats == sorted(ats)
    steps = {s["channel"]: s for s in plan["steps"]}
    assert list(steps) == ["email", "sms", "voice"]
    assert steps["email"]["authorized"] is True and steps["email"]["pretext_title"]
    assert steps["sms"]["authorized"] is False
    assert steps["sms"]["refusal_reason"] == "channel_not_authorized"
    assert "no call is placed" in steps["voice"]["safety"]
    assert plan["assist_backend"] == "mock" and plan["model_called"] is False
    assert len(plan["plan_sha256"]) == 64

    ev = _latest_audit(client, users, world)
    assert (ev["module"], ev["action"]) == ("sniper", "sniper.plan")
    assert ev["payload"]["plan_sha256"] == plan["plan_sha256"]
    assert ev["payload"]["channels_authorized"] == ["email"]


def test_plan_rejects_a_non_allowlisted_target(
    client: TestClient, users: Users, world: World
) -> None:
    r = _plan(client, users, world.out_of_scope_id)
    assert r.status_code == 403 and r.json()["detail"]["reason"] == "out_of_scope_target"
    ev = _latest_audit(client, users, world)
    assert (ev["module"], ev["action"]) == ("sniper", "gate.refused")


@pytest.mark.parametrize(
    "attributes",
    [
        {"email": "jane.doe@acme-corp.com"},  # a real-looking corporate domain
        {"email": "j@greyholdings.example", "website": "https://realcompany.co.uk/team"},
        {},  # nothing shows the subject is fictional
    ],
    ids=["real-domain", "mixed", "no-contact-point"],
)
def test_plan_rejects_a_non_fictional_target_even_when_allowlisted(
    client: TestClient,
    users: Users,
    world: World,
    clock: Clock,
    session: Session,
    attributes: dict[str, str],
) -> None:
    tid = add_target(client, users, world, name="Allowlisted Subject", attributes=attributes)
    sign_commission(client, users, world, clock, allowlist=[tid], channels=["osint", "email"])
    r = _plan(client, users, tid)
    assert r.status_code == 403, r.text
    assert r.json()["detail"]["reason"] == "non_fictional_target"
    ev = _latest_audit(client, users, world)
    assert (ev["action"], ev["payload"]["reason"]) == ("gate.refused", "non_fictional_target")
    assert session.exec(select(AuditEvent).where(AuditEvent.action == "sniper.plan")).all() == []


def test_plan_rejects_a_non_person_target(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    tid = add_target(
        client, users, world, name="Org", kind="org", attributes={"domain": "grey.example"}
    )
    sign_commission(client, users, world, clock, allowlist=[tid], channels=["osint"])
    r = _plan(client, users, tid)
    assert r.status_code == 403 and r.json()["detail"]["reason"] == "unsupported_target"


def test_plan_requires_a_writer(client: TestClient, users: Users, world: World) -> None:
    assert _plan(client, users, world.in_scope_id, who="observer").status_code == 403


# --- Assist: mock by default, gated, benign ----------------------------------------------


def test_assist_backend_is_mock_by_default(client: TestClient, users: Users) -> None:
    body = client.get("/assist/backend", headers=users.headers("observer")).json()
    assert body["name"] == "mock" and body["model_called"] is False


def test_osint_summary_is_gated_on_osint_and_audited(
    client: TestClient, users: Users, world: World
) -> None:
    client.post(f"/targets/{world.in_scope_id}/collect", headers=users.headers("operator"))
    r = client.post(
        f"/assist/targets/{world.in_scope_id}/draft",
        json={"task": "osint_summary"},
        headers=users.headers("operator"),
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["backend"] == "mock" and body["model_called"] is False
    assert body["label"].startswith("Simulation copy")
    ev = _latest_audit(client, users, world)
    assert (ev["module"], ev["action"]) == ("assist", "assist.draft")
    assert ev["payload"]["draft_sha256"] == body["draft_sha256"]


def test_pretext_draft_is_benign_and_gated_on_its_channel(
    client: TestClient, users: Users, world: World
) -> None:
    from tests.norman_helpers import seed_pretexts

    seed_pretexts(client)
    r = client.post(
        f"/assist/targets/{world.in_scope_id}/draft",
        json={"task": "pretext_draft", "channel": "email"},
        headers=users.headers("operator"),
    )
    assert r.status_code == 200, r.text
    text = r.json()["text"]
    assert text.startswith("Subject: ") and "[training link: static awareness page]" in text
    assert "<input" not in text.lower() and "password" not in text.lower()
    # sms is not on the world's commission → refused by the gate and audited.
    r = client.post(
        f"/assist/targets/{world.in_scope_id}/draft",
        json={"task": "pretext_draft", "channel": "sms"},
        headers=users.headers("operator"),
    )
    assert r.status_code == 403 and r.json()["detail"]["reason"] == "channel_not_authorized"


def test_assist_rejects_unknown_tasks_and_fields(
    client: TestClient, users: Users, world: World
) -> None:
    url = f"/assist/targets/{world.in_scope_id}/draft"
    h = users.headers("operator")
    assert client.post(url, json={"task": "write_malware"}, headers=h).status_code == 422
    assert (
        client.post(url, json={"task": "osint_summary", "prompt": "x"}, headers=h).status_code
        == 422
    )


def test_report_summary_is_audited(client: TestClient, users: Users, world: World) -> None:
    r = client.post(
        f"/assist/engagements/{world.engagement_id}/report-summary",
        headers=users.headers("operator"),
    )
    assert r.status_code == 200, r.text
    assert "refused by the authorization gate" in r.json()["text"]
    assert _latest_audit(client, users, world)["action"] == "assist.draft"


def test_benign_guard_refuses_secret_requests() -> None:
    for bad in ("Please confirm your password", "Reply with the one-time code", "card number"):
        with pytest.raises(backends.AssistOutputRefused):
            backends.assert_benign(bad)
    assert backends.assert_benign("Please review the onboarding summary.")


def test_ollama_backend_without_a_model_address_refuses_cleanly(
    client: TestClient, users: Users, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("JACKAL_ASSIST_BACKEND", "ollama")
    assert backends.get_assist_backend().name == "ollama"
    r = client.post(
        f"/assist/targets/{world.in_scope_id}/draft",
        json={"task": "osint_summary"},
        headers=users.headers("operator"),
    )
    assert r.status_code == 503 and "JACKAL_ASSIST_LOCAL_MODEL_URL" in r.json()["detail"]


# --- the fiction gate inspects the whole record, not only contact-keyed fields --------


@pytest.mark.parametrize(
    "attributes",
    [
        {"email": "alias@example.com", "linkedin_url": "https://www.linkedin.com/in/realcfo"},
        {"email": "alias@example.com", "handle": "pronet-real.com/in/realperson"},
        {"email": "alias@example.com", "notes": "verify via corp site realcorp.co.uk"},
    ],
    ids=["linkedin-url", "bare-domain", "domain-in-free-text"],
)
def test_fiction_gate_catches_real_domains_in_free_text(
    client: TestClient,
    users: Users,
    world: World,
    clock: Clock,
    attributes: dict[str, str],
) -> None:
    # A real identity hidden in a non-contact-keyed field with no "@" used to slip past the gate,
    # which only scanned contact keys and "@"-values (SECURITY_REVIEW section 3).
    tid = add_target(client, users, world, name="Hidden Real Subject", attributes=attributes)
    sign_commission(client, users, world, clock, allowlist=[tid], channels=["osint", "email"])
    r = _plan(client, users, tid)
    assert r.status_code == 403, r.text
    assert r.json()["detail"]["reason"] == "non_fictional_target"
