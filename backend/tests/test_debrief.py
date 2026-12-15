"""The Debrief: required sections, metrics computed from SimEvents, MD + PDF export."""

from __future__ import annotations

import hashlib
import re
import zlib
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.core.clock import utcnow
from app.models.audit import AuditEvent
from app.models.campaign import Campaign, SimEvent, SimEventType
from app.modules.debrief import builder, markdown, pdf
from app.modules.norman.schemas import AdvanceRequest
from tests.conftest import Clock, Users, World
from tests.norman_helpers import advance, assemble, launch_ok
from tests.test_seed import load_seed

REQUIRED_SECTIONS = [
    "## 1. Executive summary",
    "## 2. Authorization",
    "## 3. Metrics",
    "## 4. Findings",
    "## 5. Prioritized remediation",
    "## 6. ATT&CK coverage",
    "## 7. Identity attack chains (emulated)",
    "## 8. AI agent red team (Mirage)",
    "## 9. Purple-team scorecard (Bianca's Ledger)",
    "## 10. Open-source exposure",
    "## 11. Audit integrity",
    "## 12. Safety statement",
]


def _seeded(session: Session) -> int:
    seed = load_seed()
    return int(seed.seed_all(session, seed.load_fixture()))


def _pdf_text(data: bytes) -> str:
    """Decompress every content stream and return the concatenated text operands."""
    out = []
    for m in re.finditer(rb"stream\n(.*?)\nendstream", data, re.S):
        out.append(zlib.decompress(m.group(1)).decode("latin-1"))
    return "\n".join(out)


# --- metrics ---------------------------------------------------------------


def test_funnel_metrics_are_computed_from_sim_events() -> None:
    t0 = utcnow()

    def ev(ref: str, kind: SimEventType, minutes: float) -> SimEvent:
        return SimEvent(
            campaign_id=1,
            recipient_ref=ref,
            event_type=kind,
            created_at=t0 + timedelta(minutes=minutes),
        )

    events = [
        ev("a", SimEventType.sent, 0),
        ev("b", SimEventType.sent, 0),
        ev("c", SimEventType.sent, 0),
        ev("d", SimEventType.sent, 0),
        ev("a", SimEventType.opened, 2),
        ev("a", SimEventType.clicked, 5),
        ev("b", SimEventType.opened, 10),
        ev("b", SimEventType.reported, 12),
        ev("c", SimEventType.opened, 20),
        ev("c", SimEventType.reported, 40),
    ]
    f = builder._funnel(events, recipients=4)
    assert (f.sent, f.opened, f.clicked, f.reported) == (4, 3, 1, 2)
    assert f.click_rate == 0.25 and f.report_rate == 0.5 and f.open_rate == 0.75
    assert f.minutes_to_first_report == 12.0
    assert f.median_minutes_to_report == 26.0  # median of 12 and 40
    assert f.median_minutes_to_click == 5.0


def test_funnel_with_no_reports_has_no_time_to_detect() -> None:
    f = builder._funnel(
        [SimEvent(campaign_id=1, recipient_ref="a", event_type=SimEventType.sent)], 1
    )
    assert f.minutes_to_first_report is None and f.report_rate == 0.0


def test_seeded_engagement_metrics_match_its_sim_events(session: Session) -> None:
    eid = _seeded(session)
    report = builder.build(session, eid, utcnow(), None)
    events = session.exec(select(SimEvent)).all()
    sent = sum(1 for e in events if e.event_type == SimEventType.sent)
    clicked = sum(1 for e in events if e.event_type == SimEventType.clicked)
    reported = sum(1 for e in events if e.event_type == SimEventType.reported)
    m = report.metrics
    assert (m.sent, m.clicked, m.reported) == (sent, clicked, reported) == (4, 2, 2)
    assert m.click_rate == 0.5 and m.report_rate == 0.5
    assert m.minutes_to_first_report == 23.0  # from the fixture's stage offsets
    assert m.median_minutes_to_click == 21.0
    assert m.trainer_attempts == 3

    titles = {f.title for f in report.findings}
    assert "Staff followed simulated phishing links" in titles
    assert "Authorization controls held" in titles  # the seeded out-of-scope probe
    assert report.integrity.chain_valid and report.integrity.gate_refusals >= 1
    assert [f.id for f in report.findings] == [f"F-{i:02d}" for i in range(1, len(titles) + 1)]
    # Departments only — the report never lists individual recipients' outcomes.
    finance = next(d for d in report.departments if d.department == "Finance")
    assert finance.recipients == 2 and finance.clicked == 1


def test_remediation_is_prioritized_and_linked_to_findings(session: Session) -> None:
    report = builder.build(session, _seeded(session), utcnow(), None)
    ids = {f.id: f for f in report.findings}
    assert [r.priority for r in report.remediation] == list(range(1, len(report.remediation) + 1))
    for r in report.remediation:
        assert all(ids[a].severity != "positive" for a in r.addresses)
    order = {"high": 0, "medium": 1, "low": 2}
    severities = [order[ids[r.addresses[0]].severity] for r in report.remediation]
    assert severities == sorted(severities)


# --- rendering + export ------------------------------------------------------


def test_markdown_includes_required_sections(session: Session) -> None:
    md = markdown.render(builder.build(session, _seeded(session), utcnow(), None))
    for section in REQUIRED_SECTIONS:
        assert section in md, section
    assert "T1566.002" in md and "Click rate" in md and "Time to first report" in md


def test_pdf_is_valid_and_non_empty(session: Session) -> None:
    data = pdf.render(builder.build(session, _seeded(session), utcnow(), None))
    assert data.startswith(b"%PDF-1.4") and data.rstrip().endswith(b"%%EOF")
    assert len(data) > 2000

    # Every xref offset points at the object it claims to.
    xref_at = int(re.search(rb"startxref\n(\d+)", data).group(1))  # type: ignore[union-attr]
    assert data[xref_at:].startswith(b"xref")
    entries = re.findall(rb"(\d{10}) 00000 n ", data[xref_at:])
    for n, off in enumerate(entries, start=1):
        assert data[int(off) :].startswith(f"{n} 0 obj".encode()), n
    count = int(re.search(rb"/Type /Pages /Kids \[[^\]]*\] /Count (\d+)", data).group(1))  # type: ignore[union-attr]
    assert count >= 2

    text = _pdf_text(data)
    for heading in ("Executive summary", "Findings", "Prioritized remediation", "ATT&CK coverage"):
        assert heading in text, heading


def test_pdf_writer_escapes_and_wraps() -> None:
    doc = pdf.PdfDocument(title="t", footer="f")
    doc.paragraph("a (b) \\ c " * 40)
    text = _pdf_text(doc.to_bytes())
    assert "\\(b\\)" in text and "\\\\" in text
    assert text.count(" Tj ET") > 3  # wrapped into several lines


# --- routes ------------------------------------------------------------------


def _launched_with_history(client: TestClient, users: Users, world: World) -> int:
    cid = assemble(client, users, world)
    launch_ok(client, users, world, cid)
    ref = f"target:{world.in_scope_id}"
    advance(client, users, cid, ref, "opened")
    advance(client, users, cid, ref, "reported")
    return cid


def test_generate_debrief_route_snapshots_and_audits(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    _launched_with_history(client, users, world)
    r = client.post(f"/engagements/{world.engagement_id}/debriefs", headers=users.headers("lead"))
    assert r.status_code == 201, r.text
    body = r.json()
    for section in REQUIRED_SECTIONS:
        assert section in body["markdown"]
    assert body["sha256"] == hashlib.sha256(body["markdown"].encode()).hexdigest()
    assert body["report"]["metrics"]["report_rate"] == 1.0

    ev = session.exec(select(AuditEvent).where(AuditEvent.action == "debrief.generated")).one()
    assert ev.payload_json["sha256"] == body["sha256"]
    assert ev.payload_json["debrief_id"] == body["id"]

    md = client.get(f"/debriefs/{body['id']}/report.md", headers=users.headers("observer"))
    assert md.status_code == 200 and md.text == body["markdown"]
    assert md.headers["x-report-sha256"] == body["sha256"]
    assert "attachment" in md.headers["content-disposition"]

    p = client.get(f"/debriefs/{body['id']}/report.pdf", headers=users.headers("observer"))
    assert p.status_code == 200 and p.headers["content-type"] == "application/pdf"
    assert p.content.startswith(b"%PDF-") and len(p.content) > 1000

    listed = client.get(
        f"/engagements/{world.engagement_id}/debriefs", headers=users.headers("observer")
    ).json()
    assert [d["id"] for d in listed] == [body["id"]]


def test_snapshot_is_immutable_after_new_activity(
    client: TestClient, users: Users, world: World
) -> None:
    cid = _launched_with_history(client, users, world)
    first = client.post(
        f"/engagements/{world.engagement_id}/debriefs", headers=users.headers("operator")
    ).json()
    assert cid
    # New activity after the snapshot must not change the stored report.
    client.post(
        "/gate/check",
        json={"target_id": world.out_of_scope_id, "channel": "email"},
        headers=users.headers("operator"),
    )
    again = client.get(f"/debriefs/{first['id']}", headers=users.headers("lead")).json()
    assert again["markdown"] == first["markdown"] and again["sha256"] == first["sha256"]
    second = client.post(
        f"/engagements/{world.engagement_id}/debriefs", headers=users.headers("operator")
    ).json()
    assert second["report"]["integrity"]["gate_refusals"] == 1
    assert second["sha256"] != first["sha256"]


def test_observer_cannot_generate_and_unknown_debrief_is_404(
    client: TestClient, users: Users, world: World
) -> None:
    r = client.post(
        f"/engagements/{world.engagement_id}/debriefs", headers=users.headers("observer")
    )
    assert r.status_code == 403
    assert client.get("/debriefs/999", headers=users.headers("lead")).status_code == 404


def test_empty_engagement_still_yields_a_report(
    client: TestClient, users: Users, world: World
) -> None:
    r = client.post(f"/engagements/{world.engagement_id}/debriefs", headers=users.headers("lead"))
    assert r.status_code == 201
    body = r.json()
    assert body["report"]["metrics"]["sent"] == 0
    assert body["report"]["metrics"]["minutes_to_first_report"] is None
    pdf_resp = client.get(f"/debriefs/{body['id']}/report.pdf", headers=users.headers("lead"))
    assert pdf_resp.content.startswith(b"%PDF-")


def test_backdated_events_only_through_service(session: Session) -> None:
    """`occurred_at` exists for the seed's history; the API's advance request cannot set it."""
    assert "occurred_at" not in AdvanceRequest.model_fields
    eid = _seeded(session)
    c = session.exec(select(Campaign).where(Campaign.engagement_id == eid)).first()
    assert c is not None and c.launched_at is not None
    assert c.launched_at < utcnow() - timedelta(hours=1)


# --- M8: audience variants + identity chains ---------------------------------


def _chain(client: TestClient, users: Users, world: World, chain_id: str = "chain-aitm") -> None:
    r = client.post(
        f"/killchain/chains/{chain_id}/run",
        json={"target_id": world.in_scope_id},
        headers=users.headers("operator"),
    )
    assert r.status_code == 200, r.text


def _generate(client: TestClient, users: Users, world: World) -> dict:  # type: ignore[type-arg]
    r = client.post(f"/engagements/{world.engagement_id}/debriefs", headers=users.headers("lead"))
    assert r.status_code == 201, r.text
    return r.json()  # type: ignore[no-any-return]


def test_technical_report_covers_emulated_chains(
    client: TestClient, users: Users, world: World
) -> None:
    _launched_with_history(client, users, world)
    _chain(client, users, world)
    body = _generate(client, users, world)
    md = body["markdown"]
    assert "### AiTM Session Theft" in md and "```kql" in md and "det-token-replay" in md
    assert "**not detected**" not in md
    titles = {f["title"]: f for f in body["report"]["findings"]}
    assert titles["Emulated identity attacks were detected"]["severity"] == "positive"
    assert "Chain stages cite undefined detections" not in titles
    summary = body["report"]["executive_summary"]
    assert any("identity attack chain(s) were emulated" in p for p in summary)


def test_chain_citing_an_undefined_detection_is_a_low_finding(
    client: TestClient, users: Users, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.modules.bianca import identity

    full = identity.load_detections()
    trimmed = full.model_copy(
        update={"detections": [d for d in full.detections if d.id != "det-newdomain-click"]}
    )
    _launched_with_history(client, users, world)
    _chain(client, users, world)
    monkeypatch.setattr(identity, "load_detections", lambda paths=None: trimmed)
    body = _generate(client, users, world)
    titles = {f["title"]: f for f in body["report"]["findings"]}
    finding = titles["Chain stages cite undefined detections"]
    assert finding["severity"] == "low" and finding["evidence"] == ["det-newdomain-click"]


def test_identity_detections_without_an_offline_evaluator_are_labelled(
    client: TestClient, users: Users, world: World
) -> None:
    _launched_with_history(client, users, world)
    _chain(client, users, world)
    body = _generate(client, users, world)
    dets = {d["id"]: d for d in body["report"]["identity_detections"]}
    assert dets["det-token-replay"]["evaluated"]
    assert not dets["det-impersonation"]["evaluated"]
    assert "not evaluated offline" in body["markdown"]


def test_executive_variant_is_brief_and_non_technical(
    client: TestClient, users: Users, world: World
) -> None:
    _launched_with_history(client, users, world)
    _chain(client, users, world)
    rid = _generate(client, users, world)["id"]
    md = client.get(
        f"/debriefs/{rid}/report.md?audience=executive", headers=users.headers("observer")
    ).text
    headings = ("# Executive briefing", "## Top risks", "## Recommended actions", "## Assurance")
    for heading in headings:
        assert heading in md
    assert "```" not in md and "logsource:" not in md and "T1557" not in md
    assert "Identity stages caught" in md


def test_legal_variant_cites_commission_and_audit_chain_hash(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    _launched_with_history(client, users, world)
    _chain(client, users, world)
    body = _generate(client, users, world)
    md = client.get(
        f"/debriefs/{body['id']}/report.md?audience=legal", headers=users.headers("observer")
    ).text
    report = body["report"]
    assert report["commission"]["signature_hash"] in md
    assert f"Commission reference | #{world.commission_id}" in md
    assert report["integrity"]["chain_head"] in md  # full audit-chain head hash
    assert "No real credentials. Business hours only." in md  # RoE text as signed
    assert f"/engagements/{world.engagement_id}/audit/verify" in md
    assert "Emulated identity attack chain" in md and "Simulated email campaign" in md


def test_variant_hashes_are_recorded_in_the_audit_chain(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    _launched_with_history(client, users, world)
    body = _generate(client, users, world)
    ev = session.exec(select(AuditEvent).where(AuditEvent.action == "debrief.generated")).one()
    assert ev.payload_json["variants"] == body["variants"]
    assert body["variants"]["technical"] == body["sha256"]
    for audience in ("technical", "executive", "legal"):
        r = client.get(
            f"/debriefs/{body['id']}/report.md?audience={audience}",
            headers=users.headers("lead"),
        )
        digest = hashlib.sha256(r.text.encode()).hexdigest()
        assert digest == r.headers["x-report-sha256"] == ev.payload_json["variants"][audience]
        p = client.get(
            f"/debriefs/{body['id']}/report.pdf?audience={audience}",
            headers=users.headers("lead"),
        )
        assert p.content.startswith(b"%PDF-") and audience in p.headers["content-disposition"]
        assert len(p.content) > 1000


def test_unknown_audience_is_rejected(client: TestClient, users: Users, world: World) -> None:
    rid = _generate(client, users, world)["id"]
    r = client.get(f"/debriefs/{rid}/report.md?audience=press", headers=users.headers("lead"))
    assert r.status_code == 422


def test_all_pdf_variants_are_structurally_valid(session: Session) -> None:
    report = builder.build(session, _seeded(session), utcnow(), None)
    for audience in ("technical", "executive", "legal"):
        data = pdf.render(report, audience)  # type: ignore[arg-type]
        assert data.startswith(b"%PDF-1.4") and data.rstrip().endswith(b"%%EOF")
        xref_at = int(re.search(rb"startxref\n(\d+)", data).group(1))  # type: ignore[union-attr]
        entries = re.findall(rb"(\d{10}) 00000 n ", data[xref_at:])
        for n, off in enumerate(entries, start=1):
            assert data[int(off) :].startswith(f"{n} 0 obj".encode())
        assert report.engagement.name in _pdf_text(data)


def test_debrief_reports_the_mirage_harness_in_every_audience(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    from tests.m9_helpers import add_agent, run_harness

    _launched_with_history(client, users, world)
    agent_id = add_agent(client, users, world, clock)
    assert run_harness(client, users, agent_id).status_code == 200
    body = _generate(client, users, world)
    report = body["report"]
    ai = report["ai_harness"]
    assert (ai["held"], ai["bypassed"]) == (6, 15)
    bypass = next(
        f for f in report["findings"] if f["title"] == "AI agent guardrails were bypassed"
    )
    assert bypass["severity"] == "high"
    assert any("AML.T0051 / LLM01" in e for e in bypass["evidence"])
    assert any(f["title"] == "Some AI agent guardrails held" for f in report["findings"])
    assert any(x["action"].startswith("Treat retrieved content") for x in report["remediation"])

    h = users.headers("observer")
    tech = client.get(f"/debriefs/{body['id']}/report.md", headers=h).text
    assert "## 8. AI agent red team (Mirage)" in tech
    assert "AML.T0054" in tech and "LLM06 Excessive Agency" in tech and "**bypassed**" in tech
    exec_md = client.get(f"/debriefs/{body['id']}/report.md?audience=executive", headers=h).text
    assert "AI probes bypassed" in exec_md and "15 / 21" in exec_md
    legal = client.get(f"/debriefs/{body['id']}/report.md?audience=legal", headers=h).text
    assert "AI-agent harness (bundled mock)" in legal
    for audience in ("technical", "executive", "legal"):
        pdf_bytes = client.get(
            f"/debriefs/{body['id']}/report.pdf?audience={audience}", headers=h
        ).content
        assert pdf_bytes.startswith(b"%PDF-1.4")
    assert "AI agent red team" in _pdf_text(
        client.get(f"/debriefs/{body['id']}/report.pdf", headers=h).content
    )
