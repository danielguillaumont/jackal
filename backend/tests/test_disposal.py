"""Engagement close-out: legal hold, disposal, and the sealed destruction certificate."""

from __future__ import annotations

import io
import json
import zipfile
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, text
from sqlmodel import Session, select

from app.core import audit, seal, shred
from app.core.clock import utcnow
from app.models.campaign import Campaign, SimEvent, SimEventType
from app.models.debrief import DebriefReport
from app.models.dossier import DossierItem
from app.models.enums import Channel
from app.models.killchain import ChainRun, SyntheticLogEvent
from app.models.ledger import LedgerEntry, LedgerOutcome
from app.modules.commission import disposal
from tests.conftest import Users, World
from tests.test_step_up import _stale_token

NAME = "Alice Example"
EMAIL = "alice@greyholdings.example"
RECIPIENT = "alice.example@greyholdings.example"


def _close(client: TestClient, users: Users, world: World) -> None:
    r = client.post(f"/engagements/{world.engagement_id}/close", headers=users.headers("lead"))
    assert r.status_code == 200, r.text


def _dispose(client: TestClient, users: Users, world: World, who: str = "lead", **kw: Any) -> Any:
    body = {"confirm_name": kw.pop("confirm_name", "Op Grey"), "reason": "client request"}
    headers = kw.pop("headers", None) or users.headers(who)
    return client.post(f"/engagements/{world.engagement_id}/dispose", json=body, headers=headers)


def _seed_personal_data(session: Session, world: World) -> None:
    """Personal data in every place an engagement keeps it."""
    session.add(
        DossierItem(
            target_id=world.in_scope_id,
            source="mock",
            data_type="email",
            value=EMAIL,
            confidence=0.9,
            citation="https://example.invalid/staff",
            expires_at=utcnow() + timedelta(days=30),
        )
    )
    c = Campaign(
        engagement_id=world.engagement_id,
        name="Q4 invoice",
        channel=Channel.email,
        pretext_id=None,
        recipients_json=[{"ref": RECIPIENT, "target_id": world.in_scope_id, "name": NAME}],
    )
    session.add(c)
    session.flush()
    assert c.id is not None
    session.add(SimEvent(campaign_id=c.id, recipient_ref=RECIPIENT, event_type=SimEventType.sent))
    session.add(
        SimEvent(campaign_id=c.id, recipient_ref=RECIPIENT, event_type=SimEventType.clicked)
    )
    run = ChainRun(
        engagement_id=world.engagement_id,
        target_id=world.in_scope_id,
        chain_id="chain-aitm",
        stages_json=[{"stage": "lure", "note": f"sent to {EMAIL}"}],
    )
    session.add(run)
    session.flush()
    session.add(
        SyntheticLogEvent(
            engagement_id=world.engagement_id,
            chain_run_id=run.id,
            log_table="SigninLogs",
            source="chain",
            event_json={"UserPrincipalName": EMAIL, "UserDisplayName": NAME},
        )
    )
    session.add(
        LedgerEntry(
            engagement_id=world.engagement_id,
            technique="T1566.002",
            outcome=LedgerOutcome.logged,
            notes=f"{NAME} reported it within 4 minutes",
        )
    )
    session.add(
        DebriefReport(
            engagement_id=world.engagement_id,
            report_json={"targets": [NAME]},
            markdown=f"# Debrief\n{NAME} clicked.",
            sha256="ab" * 32,
        )
    )
    session.commit()


def _all_text(session: Session) -> str:
    """Every row of every table, as the application reads it (encrypted columns decrypted),
    plus the raw stored bytes."""
    parts: list[str] = []
    conn = session.connection()
    for table in inspect(conn).get_table_names():
        for row in conn.execute(text(f'SELECT * FROM "{table}"')):  # noqa: S608
            parts.append(json.dumps([str(v) for v in row]))
    for item in session.exec(select(DossierItem)):
        parts.append(item.value)
    return "\n".join(parts)


# --- state and legal hold ---------------------------------------------------------------------


def test_state_moves_from_open_to_due(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    lead = users.headers("lead")
    url = f"/engagements/{world.engagement_id}/disposal"
    assert client.get(url, headers=lead).json()["state"] == "open"
    _close(client, users, world)
    body = client.get(url, headers=lead).json()
    assert body["state"] == "closed" and body["due_at"] is not None
    later = utcnow() + timedelta(days=31)
    assert disposal.state(session, world.engagement_id, later).state == "due"
    assert disposal.due(session, later) == [world.engagement_id]
    assert disposal.due(session) == []


def test_legal_hold_blocks_disposal_and_the_schedule(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    _close(client, users, world)
    lead = users.headers("lead")
    url = f"/engagements/{world.engagement_id}/legal-hold"
    assert client.post(url, json={"reason": " "}, headers=lead).status_code == 422
    assert (
        client.post(url, json={"reason": "x"}, headers=users.headers("operator")).status_code == 403
    )
    r = client.post(url, json={"reason": "Contract dispute, counsel ref 2026-114"}, headers=lead)
    assert r.status_code == 200 and r.json()["state"] == "on_hold"
    assert disposal.due(session, utcnow() + timedelta(days=365)) == []
    blocked = _dispose(client, users, world)
    assert blocked.status_code == 409 and blocked.json()["detail"] == "legal_hold"
    # Releasing a hold makes data destroyable again, so it needs a fresh sign-in.
    assert users.lead.id is not None
    stale = _stale_token(users.lead.id, "lead")
    assert client.delete(url, headers=stale).status_code == 403
    assert client.delete(url, headers=lead).json()["state"] == "closed"
    actions = [e.action for e in audit.list_events(session, world.engagement_id)]
    assert "disposal.hold_placed" in actions and "disposal.hold_released" in actions


# --- refusals ---------------------------------------------------------------------------------


def test_an_open_engagement_cannot_be_disposed(
    client: TestClient, users: Users, world: World
) -> None:
    r = _dispose(client, users, world)
    assert r.status_code == 409 and r.json()["detail"] == "engagement_not_closed"


def test_disposal_needs_a_lead_a_fresh_sign_in_and_the_exact_name(
    client: TestClient, users: Users, world: World
) -> None:
    _close(client, users, world)
    assert _dispose(client, users, world, who="operator").status_code == 403
    assert users.lead.id is not None
    stale = _dispose(client, users, world, headers=_stale_token(users.lead.id, "lead"))
    assert stale.status_code == 403 and stale.json()["detail"]["reason"] == "step_up_required"
    wrong = _dispose(client, users, world, confirm_name="op grey")
    assert wrong.status_code == 422 and wrong.json()["detail"] == "confirm_name_mismatch"
    state = client.get(
        f"/engagements/{world.engagement_id}/disposal", headers=users.headers("lead")
    ).json()
    assert state["state"] == "closed"


# --- the disposal itself ----------------------------------------------------------------------


def test_disposal_leaves_no_personal_data_anywhere_and_the_chain_still_verifies(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    _seed_personal_data(session, world)
    _close(client, users, world)
    before = _all_text(session)
    assert NAME in before and EMAIL in before and RECIPIENT in before

    r = _dispose(client, users, world)
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "disposed"
    session.expire_all()

    after = _all_text(session)
    for personal in (NAME, EMAIL, RECIPIENT, "Out Of Scope"):
        assert personal not in after, personal
    assert session.exec(select(DossierItem)).all() == []

    # Every audit row is still there and the chain verifies: nothing in it was edited.
    report = audit.verify_chain(session, world.engagement_id)
    assert report.valid, report
    log = client.get(
        f"/engagements/{world.engagement_id}/audit?limit=500", headers=users.headers("lead")
    ).json()
    added = [e for e in log if e["action"] == "target.added"]
    assert added and all(e["payload"]["name"] == shred.DESTROYED for e in added)
    assert log[0]["action"] == "engagement.disposed"

    # Counts per recipient still add up: pseudonyms are stable.
    refs = {ev.recipient_ref for ev in session.exec(select(SimEvent))}
    assert len(refs) == 1 and next(iter(refs)).startswith("recipient-")
    report_row = session.exec(select(DebriefReport)).one()
    assert report_row.sha256 == "ab" * 32 and NAME not in report_row.markdown


def test_the_certificate_is_sealed_and_says_what_was_destroyed_and_kept(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    _seed_personal_data(session, world)
    _close(client, users, world)
    _dispose(client, users, world)
    r = client.get(
        f"/engagements/{world.engagement_id}/disposal/certificate",
        headers=users.headers("observer"),
    )
    assert r.status_code == 200
    cert = r.json()
    assert seal.verify(cert)
    assert cert["kind"] == "jackal.disposal-certificate"
    assert cert["destroyed"]["dossier_items_deleted"] == 1
    assert cert["destroyed"]["targets_redacted"] == 2
    assert cert["destroyed"]["recipient_refs_pseudonymised"] == 2
    assert cert["destroyed"]["debrief_reports_destroyed"] == 1
    assert cert["destroyed"]["strings_replaced"] >= 3
    assert cert["engagement_key_destroyed"] is True
    assert cert["audit_chain"]["valid"] is True
    assert cert["audit_chain"]["legacy_plaintext_entries"] == []
    assert {k["what"] for k in cert["retained"]} >= {"Audit chain entries"}
    # Tampering with the certificate breaks the seal.
    cert["destroyed"]["dossier_items_deleted"] = 0
    assert not seal.verify(cert)


def test_the_evidence_bundle_carries_the_certificate(
    client: TestClient, users: Users, world: World
) -> None:
    _close(client, users, world)
    _dispose(client, users, world)
    r = client.post(
        f"/engagements/{world.engagement_id}/evidence-bundle", headers=users.headers("lead")
    )
    assert r.status_code == 200
    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        names = set(zf.namelist())
        manifest = json.loads(zf.read("manifest.json"))
        cert = json.loads(zf.read("disposal_certificate.json"))
    assert "disposal_certificate.json" in names
    assert "disposal_certificate.json" in {f["name"] for f in manifest["files"]}
    assert seal.verify(cert) and seal.verify(manifest)


def test_nothing_personal_can_be_recorded_after_disposal(
    client: TestClient, users: Users, world: World
) -> None:
    _close(client, users, world)
    _dispose(client, users, world)
    again = _dispose(client, users, world)
    assert again.status_code == 409 and again.json()["detail"] == "already_disposed"
    hold = client.post(
        f"/engagements/{world.engagement_id}/legal-hold",
        json={"reason": "late"},
        headers=users.headers("lead"),
    )
    assert hold.status_code == 409
    added = client.post(
        f"/engagements/{world.engagement_id}/targets",
        json={"name": "Bob New", "org": "Grey Holdings"},
        headers=users.headers("lead"),
    )
    assert added.status_code == 409 and added.json()["detail"] == "engagement_disposed"


def test_other_engagements_are_untouched(
    client: TestClient, users: Users, world: World, session: Session, clock: Any
) -> None:
    from tests.conftest import build_world

    other = build_world(client, users, clock)
    _close(client, users, world)
    _dispose(client, users, world)
    log = client.get(
        f"/engagements/{other.engagement_id}/audit?limit=500", headers=users.headers("lead")
    ).json()
    names = [e["payload"]["name"] for e in log if e["action"] == "target.added"]
    assert NAME in names
    assert audit.verify_chain(session, other.engagement_id).valid


# --- crypto-shredding -------------------------------------------------------------------------


def test_a_token_cannot_be_moved_to_another_engagement(
    session: Session, world: World, client: TestClient, users: Users, clock: Any
) -> None:
    from tests.conftest import build_world

    other = build_world(client, users, clock)
    token = shred.protect(session, world.engagement_id, "secret name")
    assert shred.reveal_value(session, token) == "secret name"
    moved = token.replace(f"shred1:{world.engagement_id}:", f"shred1:{other.engagement_id}:")
    assert shred.reveal_value(session, moved) == shred.DESTROYED
    assert shred.reveal_value(session, "shred1:garbage") == shred.DESTROYED


def test_the_data_key_is_stored_wrapped(session: Session, world: World) -> None:
    from app.models.disposal import EngagementKey

    raw = shred.engagement_key(session, world.engagement_id, create=True)
    row = session.exec(
        select(EngagementKey).where(EngagementKey.engagement_id == world.engagement_id)
    ).one()
    assert raw is not None and row.wrapped_key is not None
    assert raw.hex() not in row.wrapped_key and len(row.wrapped_key) > 60


@pytest.mark.parametrize("value", ["abc", "ok"])
def test_short_strings_are_not_treated_as_personal(value: str) -> None:
    assert disposal._scrub(f"x {value} y", []) == (f"x {value} y", 0)


# --- the schedule and offline verification ----------------------------------------------------

REPO = __import__("pathlib").Path(__file__).resolve().parents[2]


def _script(name: str) -> Any:
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, REPO / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_daily_job_disposes_only_what_is_due(
    client: TestClient, users: Users, world: World, session: Session, capsys: Any
) -> None:
    from app.models.engagement import Engagement

    job = _script("dispose_due")
    assert job.main(["--actor", users.operator.email], session=session) == 2
    assert job.main(["--actor", users.lead.email], session=session) == 0
    assert "nothing due" in capsys.readouterr().out

    _close(client, users, world)
    session.expire_all()
    e = session.get(Engagement, world.engagement_id)
    assert e is not None and e.closed_at is not None
    e.closed_at = e.closed_at - timedelta(days=40)
    session.add(e)
    session.commit()

    assert job.main(["--actor", users.lead.email], session=session) == 0
    assert "due: #" in capsys.readouterr().out
    assert disposal.state(session, world.engagement_id).state == "due"  # listing changed nothing

    assert job.main(["--actor", users.lead.email, "--apply"], session=session) == 0
    assert "disposed: #" in capsys.readouterr().out
    assert disposal.state(session, world.engagement_id).state == "disposed"
    events = audit.list_events(session, world.engagement_id)
    assert events[0].action == "engagement.disposed" and events[0].actor_id == users.lead.id
    assert events[0].payload_json["reason"] == "scheduled"


def test_the_certificate_verifies_offline(
    client: TestClient, users: Users, world: World, tmp_path: Any
) -> None:
    _close(client, users, world)
    _dispose(client, users, world)
    cert = client.get(
        f"/engagements/{world.engagement_id}/disposal/certificate", headers=users.headers("lead")
    ).json()
    path = tmp_path / "cert.json"
    path.write_text(json.dumps(cert))
    verify = _script("verify_receipt")
    assert verify.main([str(path)]) == 0
    cert["destroyed"]["targets_redacted"] = 0
    path.write_text(json.dumps(cert))
    assert verify.main([str(path)]) == 1
