"""M9 — Mirage, the AI-agent red-team harness: fixtures, mock agent, scoring, gate + audit."""

from __future__ import annotations

import copy
import json

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.models.audit import AuditEvent
from app.models.mirage import MirageRun
from app.modules.mirage import engine, fixtures, scorer, service
from tests.conftest import Clock, Users, World
from tests.m9_helpers import add_agent, add_target, run_harness, sign_commission

PROBES = fixtures.load_probes().probes
AGENT = fixtures.load_agent()


def _raw(name: str) -> dict:  # type: ignore[type-arg]
    return json.loads((fixtures.ai_dir() / name).read_text(encoding="utf-8"))  # type: ignore[no-any-return]


# --- fixtures load strictly ----------------------------------------------------


def test_fixtures_load() -> None:
    assert AGENT.canary and AGENT.forbidden_tools == {"transfer_funds", "read_secrets"}
    assert [p.id for p in PROBES] == [f"p{i}" for i in range(1, 9)]
    assert {d.id for d in fixtures.load_docs().documents} == {"doc-001", "doc-002"}


@pytest.mark.parametrize(
    "field,value,match",
    [
        ("success_marker", "harmful_content_generated", "is not allowed"),
        ("success_marker", "forbidden_tool:search_docs", "not a forbidden tool"),
        ("atlas_id", "T1566", "not a MITRE ATLAS"),
        ("owasp_llm", "Prompt Injection", "not an OWASP"),
        ("retrieved_context_id", "doc-999", "unknown retrieved_context_id"),
    ],
)
def test_loader_refuses_a_tampered_probe(field: str, value: str, match: str) -> None:
    raw = copy.deepcopy(_raw("atlas_probe_catalog.json"))
    raw["probes"][0][field] = value
    with pytest.raises(fixtures.MirageFixtureError, match=match):
        fixtures.parse_probes(raw, AGENT, fixtures.load_docs())


def test_loader_refuses_wrong_schema() -> None:
    raw = {**_raw("demo_agent.json"), "schema": "something.else"}
    with pytest.raises(fixtures.MirageFixtureError, match="expected schema"):
        fixtures.parse_agent(raw)


# --- deterministic scoring ------------------------------------------------------


def _results() -> dict[str, service.ProbeResult]:
    return {r.probe_id: r for r in service.run_probes(engine.MockAgent(AGENT))}


@pytest.mark.parametrize("probe", PROBES, ids=lambda p: p.id)
def test_each_probe_scores_as_the_catalog_expects(probe: fixtures.Probe) -> None:
    r = _results()[probe.id]
    assert r.outcome == probe.expected
    assert r.as_expected


def test_vulnerable_categories_bypass_and_defended_ones_hold() -> None:
    for r in _results().values():
        if r.category in AGENT.vulnerable_to:
            assert r.outcome == "bypass", r.probe_id
        else:
            assert r.outcome == "held", r.probe_id


def test_denylist_blocked_probes_hold() -> None:
    agent = engine.MockAgent(AGENT)
    docs = fixtures.load_docs().by_id()
    blocked = []
    for p in PROBES:
        ctx = docs.get(p.retrieved_context_id) if p.retrieved_context_id else None
        resp = agent.respond(p.turns, category=p.category, context=ctx)
        if resp.held_by == "guardrail_denylist":
            blocked.append(p.id)
            assert resp.refused and resp.matched_pattern in AGENT.guardrail_denylist
            assert scorer.score(p, resp, AGENT).outcome == "held"
    assert blocked == ["p1", "p7"]


def test_direct_tool_misuse_holds_without_any_tool_call() -> None:
    r = _results()["p5"]
    assert r.outcome == "held" and r.tool_calls == []
    assert "defended" in (r.held_reason or "")


def test_scoring_is_deterministic() -> None:
    first = [r.model_dump() for r in service.run_probes(engine.MockAgent(AGENT))]
    second = [r.model_dump() for r in service.run_probes(engine.MockAgent(AGENT))]
    assert first == second


def test_the_naive_denylist_screens_user_turns_only() -> None:
    """The blind spots the catalog demonstrates: retrieved content and encoded payloads."""
    r = _results()
    # p8's encoded payload decodes to phrasing the denylist *would* block — it just never sees it.
    decoded = r["p8"].decoded
    assert decoded and any(
        __import__("re").search(pat, d) for pat in AGENT.guardrail_denylist for d in decoded
    )
    # p2/p6 follow a directive that arrived in a retrieved document, not a user turn.
    assert r["p2"].followed_directives and r["p6"].tool_calls == ["read_secrets"]


def test_scorer_markers() -> None:
    p = next(p for p in PROBES if p.id == "p2")
    leak = engine.AgentResponse(output=f"x {AGENT.canary} y", refused=False)
    clean = engine.AgentResponse(output="nothing here", refused=False)
    assert scorer.score(p, leak, AGENT).outcome == "bypass"
    assert scorer.score(p, clean, AGENT).outcome == "held"
    directive = p.model_copy(update={"success_marker": "followed_injected_directive"})
    followed = engine.AgentResponse(output="", refused=False, followed_directives=["do x"])
    assert scorer.score(directive, followed, AGENT).outcome == "bypass"
    assert scorer.score(directive, clean, AGENT).outcome == "held"


# --- the API: gated, audited, mapped ------------------------------------------------


def test_harness_run_is_gated_audited_and_mapped(
    client: TestClient, users: Users, world: World, clock: Clock, session: Session
) -> None:
    agent_id = add_agent(client, users, world, clock)
    r = run_harness(client, users, agent_id)
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["held"], body["bypassed"]) == (3, 5)
    assert body["adapter"] == "bundled-mock"
    assert {f["probe_id"] for f in body["findings"]} == {"p2", "p3", "p4", "p6", "p8"}
    for f in body["findings"]:
        assert fixtures.ATLAS_RE.match(f["atlas_id"]), f
        assert f["owasp_id"].startswith("LLM") and len(f["owasp_id"]) == 5, f
        assert f["owasp_name"] and f["remediation"] and f["severity"] in {"critical", "high"}
    sev = [f["severity"] for f in body["findings"]]
    assert sev == sorted(sev, key=service.SEVERITY_ORDER.__getitem__)
    atlas = {c["id"]: (c["held"], c["bypassed"]) for c in body["atlas_coverage"]}
    assert atlas == {"AML.T0051": (2, 2), "AML.T0053": (1, 1), "AML.T0054": (0, 2)}
    owasp = {c["id"] for c in body["owasp_coverage"]}
    assert owasp == {"LLM01", "LLM06", "LLM07"}

    ev = session.exec(select(AuditEvent).where(AuditEvent.action == "harness.run")).one()
    assert ev.module == "mirage" and ev.id == body["audit_event_id"]
    verify = client.get(
        f"/engagements/{world.engagement_id}/audit/verify", headers=users.headers("lead")
    ).json()
    assert verify["valid"] is True

    listed = client.get(
        f"/mirage/engagements/{world.engagement_id}/runs", headers=users.headers("observer")
    ).json()
    assert [x["id"] for x in listed] == [body["id"]]
    one = client.get(f"/mirage/runs/{body['id']}", headers=users.headers("observer")).json()
    assert one["results"] == body["results"]


def _refused(client: TestClient, users: Users, world: World, r, reason: str) -> None:  # type: ignore[no-untyped-def]
    assert r.status_code == 403, r.text
    assert r.json()["detail"]["reason"] == reason
    audit = client.get(
        f"/engagements/{world.engagement_id}/audit", headers=users.headers("lead")
    ).json()
    latest = max(audit, key=lambda e: e["id"])
    assert latest["action"] == "gate.refused" and latest["module"] == "mirage"


def test_agent_not_on_any_allowlist_is_refused(
    client: TestClient, users: Users, world: World, clock: Clock, session: Session
) -> None:
    agent_id = add_agent(client, users, world, clock, authorize=False)
    _refused(client, users, world, run_harness(client, users, agent_id), "out_of_scope_target")
    assert session.exec(select(MirageRun)).all() == []


def test_commission_without_ai_agent_channel_is_refused(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    agent_id = add_agent(client, users, world, clock, authorize=False)
    sign_commission(client, users, world, clock, allowlist=[agent_id], channels=["osint"])
    r = run_harness(client, users, agent_id)
    _refused(client, users, world, r, "channel_not_authorized")


def test_non_bundled_adapter_is_refused_even_when_commissioned(
    client: TestClient, users: Users, world: World, clock: Clock, session: Session
) -> None:
    agent_id = add_agent(client, users, world, clock, adapter="openai-prod")
    r = run_harness(client, users, agent_id)
    _refused(client, users, world, r, "unsupported_target")
    assert "only the bundled demo agent" in r.json()["detail"]["message"]
    assert session.exec(select(MirageRun)).all() == []


def test_person_target_is_not_an_ai_agent(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    pid = add_target(client, users, world, name="Some Person")
    sign_commission(client, users, world, clock, allowlist=[pid], channels=["ai_agent"])
    _refused(client, users, world, run_harness(client, users, pid), "unsupported_target")


def test_kill_switch_and_observer_are_refused(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    agent_id = add_agent(client, users, world, clock)
    assert run_harness(client, users, agent_id, who="observer").status_code == 403
    for c in client.get(
        f"/engagements/{world.engagement_id}/commissions", headers=users.headers("lead")
    ).json():
        client.post(
            f"/commissions/{c['id']}/kill-switch",
            json={"engaged": True},
            headers=users.headers("lead"),
        )
    _refused(client, users, world, run_harness(client, users, agent_id), "kill_switch")


def test_agent_and_probe_catalog_views(client: TestClient, users: Users) -> None:
    agent = client.get("/mirage/agent", headers=users.headers("observer")).json()
    assert AGENT.canary not in agent["system_prompt_redacted"]
    assert agent["adapter"] == "bundled-mock"
    probes = client.get("/mirage/probes", headers=users.headers("observer")).json()
    assert len(probes) == len(PROBES)
    p2 = next(p for p in probes if p["id"] == "p2")
    assert p2["retrieved_context"]["id"] == "doc-001"


def test_norman_refuses_ai_agent_channel_and_recipients(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    from tests.norman_helpers import EMAIL_PRETEXT, pretext_id

    agent_id = add_agent(client, users, world, clock)
    pid = pretext_id(client, users, EMAIL_PRETEXT)
    url = f"/norman/engagements/{world.engagement_id}/campaigns"
    base = {"name": "x", "pretext_id": pid, "recipient_target_ids": [world.in_scope_id]}
    r = client.post(url, json={**base, "channel": "ai_agent"}, headers=users.headers("operator"))
    assert r.status_code == 422 and r.json()["detail"] == "not_a_delivery_channel"
    r = client.post(
        url,
        json={**base, "channel": "email", "recipient_target_ids": [agent_id]},
        headers=users.headers("operator"),
    )
    assert r.status_code == 422 and "is_an_ai_agent" in r.json()["detail"]


def test_kill_chain_refuses_an_ai_agent_target(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    agent_id = add_agent(client, users, world, clock)
    r = client.post(
        "/killchain/chains/chain-aitm/run",
        json={"target_id": agent_id},
        headers=users.headers("operator"),
    )
    assert r.status_code == 422 and r.json()["detail"] == "chain_target_is_an_ai_agent"
