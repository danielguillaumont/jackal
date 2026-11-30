"""The Debrief: required sections, metrics computed from SimEvents, MD + PDF export."""

from __future__ import annotations

import hashlib
import re
import zlib
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.core.clock import utcnow
from app.models.audit import AuditEvent
from app.models.campaign import Campaign, SimEvent, SimEventType
from app.modules.debrief import builder, markdown, pdf
from app.modules.norman.schemas import AdvanceRequest
from tests.conftest import Users, World
from tests.norman_helpers import advance, assemble, launch_ok
from tests.test_seed import load_seed

REQUIRED_SECTIONS = [
    "## 1. Executive summary",
    "## 2. Authorization",
    "## 3. Metrics",
    "## 4. Findings",
    "## 5. Prioritized remediation",
    "## 6. ATT&CK coverage",
    "## 7. Open-source exposure",
    "## 8. Audit integrity",
    "## 9. Safety statement",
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
