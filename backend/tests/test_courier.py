"""The Courier: importing a real delivery platform's results, gated, audited, and capture-free."""

from __future__ import annotations

import json
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.models.audit import AuditEvent
from app.models.campaign import SimEvent
from tests.conftest import Clock, Users, World
from tests.norman_helpers import EMAIL_PRETEXT, assemble, pretext_id

ALICE = "alice@greyholdings.example"
CANARY = "Courier-Canary-Passphrase-91c2"


def _iso(clock: Clock, minutes: float) -> str:
    # GoPhish writes nanosecond fractions and an offset.
    return (clock.now + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.123456789+00:00")


def _timeline(clock: Clock, *events: tuple[str, str, float], details: object = "") -> bytes:
    return json.dumps(
        {
            "id": 7,
            "name": "Q4 supplier lure",
            "results": [],
            "timeline": [
                {
                    "email": "",
                    "time": _iso(clock, -40),
                    "message": "Campaign Created",
                    "details": "",
                }
            ]
            + [
                {
                    "email": email,
                    "time": _iso(clock, minutes),
                    "message": message,
                    "details": details if message == "Submitted Data" else "",
                }
                for email, message, minutes in events
            ],
        }
    ).encode()


def _import(client: TestClient, users: Users, cid: int, data: bytes, who: str = "operator"):  # type: ignore[no-untyped-def]
    return client.post(
        f"/norman/campaigns/{cid}/courier/import",
        content=data,
        headers={**users.headers(who), "Content-Type": "application/octet-stream"},
    )


def test_import_records_stages_refuses_strangers_and_audits(
    client: TestClient, users: Users, world: World, clock: Clock, session: Session
) -> None:
    cid = assemble(client, users, world)
    data = _timeline(
        clock,
        (ALICE, "Email Sent", -30),
        (ALICE, "Email Opened", -25),
        (ALICE, "Clicked Link", -24),
        (ALICE, "Email Reported", -20),
        ("stranger@vendor.example", "Email Sent", -30),
        ("stranger@vendor.example", "Clicked Link", -10),
    )
    r = _import(client, users, cid, data)
    assert r.status_code == 201, r.text
    rep = r.json()
    assert rep["format"] == "gophish:results-json"
    assert rep["imported"] == {"sent": 1, "opened": 1, "clicked": 1, "reported": 1, "trained": 0}
    assert rep["refused"] == {"out_of_scope_target": 2}
    assert rep["refused_emails"] == ["stranger@vendor.example"]
    assert rep["ignored"] == 1  # "Campaign Created"

    camp = client.get(f"/norman/campaigns/{cid}", headers=users.headers("operator")).json()
    assert camp["status"] == "active"
    stats = client.get(f"/norman/campaigns/{cid}/stats", headers=users.headers("operator")).json()
    assert stats["click_rate"] == 1.0 and stats["report_rate"] == 1.0

    ev = session.exec(select(AuditEvent).where(AuditEvent.action == "courier.imported")).one()
    assert ev.payload_json["refused"] == {"out_of_scope_target": 2}

    # Re-importing the same export adds nothing.
    again = _import(client, users, cid, data).json()
    assert again["duplicates"] == 4 and sum(again["imported"].values()) == 0


def test_captured_submission_is_refused_whole_and_never_stored(
    client: TestClient, users: Users, world: World, clock: Clock, session: Session
) -> None:
    """§2.1: an export carrying captured form data is refused; the payload goes nowhere."""
    cid = assemble(client, users, world)
    details = json.dumps(
        {"payload": {"rid": ["abc"], "username": [ALICE], "password": [CANARY]}, "browser": {}}
    )
    data = _timeline(
        clock,
        (ALICE, "Email Sent", -30),
        (ALICE, "Clicked Link", -24),
        (ALICE, "Submitted Data", -23),
        details=details,
    )
    r = _import(client, users, cid, data)
    assert r.status_code == 422
    assert r.json()["detail"]["reason"] == "credential_capture_refused"
    assert CANARY not in r.text

    assert session.exec(select(SimEvent).where(SimEvent.campaign_id == cid)).all() == []
    refused = session.exec(select(AuditEvent).where(AuditEvent.action == "courier.refused")).one()
    assert refused.payload_json["reason"] == "credential_capture_refused"
    for ev in session.exec(select(AuditEvent)).all():
        assert CANARY not in json.dumps(ev.payload_json)


def test_submission_without_payload_counts_as_a_click(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    cid = assemble(client, users, world)
    data = _timeline(
        clock,
        (ALICE, "Email Sent", -30),
        (ALICE, "Submitted Data", -23),
        details=json.dumps({"payload": {"rid": ["abc"]}}),
    )
    rep = _import(client, users, cid, data).json()
    assert rep["submitted_as_clicked"] == 1
    assert rep["imported"]["clicked"] == 1


def test_events_outside_the_commission_window_are_refused(
    client: TestClient, users: Users, world: World, clock: Clock, session: Session
) -> None:
    cid = assemble(client, users, world)
    # The commission starts an hour before "now": a send three hours ago is not covered.
    data = _timeline(clock, (ALICE, "Email Sent", -180), (ALICE, "Email Opened", -170))
    r = _import(client, users, cid, data)
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == "all_rows_refused"
    assert r.json()["detail"]["refused"] == {"window_expired": 2}
    assert session.exec(select(SimEvent).where(SimEvent.campaign_id == cid)).all() == []

    mixed = _timeline(clock, (ALICE, "Email Sent", -180), (ALICE, "Email Opened", -10))
    rep = _import(client, users, cid, mixed).json()
    assert rep["refused"] == {"window_expired": 1} and rep["imported"]["opened"] == 1


def test_kill_switch_refuses_import(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    cid = assemble(client, users, world)
    k = client.post(
        f"/commissions/{world.commission_id}/kill-switch",
        json={"engaged": True},
        headers=users.headers("lead"),
    )
    assert k.status_code == 200, k.text
    r = _import(client, users, cid, _timeline(clock, (ALICE, "Email Sent", -10)))
    assert r.status_code == 403
    assert r.json()["detail"]["refused"] == {"kill_switch": 1}


def test_results_csv_and_raw_events_csv(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    cid = assemble(client, users, world)
    results_csv = (
        "id,status,ip,latitude,longitude,send_date,reported,modified_date,email,first_name\n"
        f"r1,Clicked Link,192.0.2.5,0,0,{_iso(clock, -30)},true,{_iso(clock, -5)},{ALICE},Alice\n"
    ).encode()
    rep = _import(client, users, cid, results_csv).json()
    assert rep["format"] == "gophish:results-csv"
    assert rep["imported"] == {"sent": 1, "opened": 1, "clicked": 1, "reported": 1, "trained": 0}

    cid2 = assemble(client, users, world)
    raw_csv = (
        "campaign_id,email,time,message,details\n"
        f"7,{ALICE},{_iso(clock, -30)},Email Sent,\n"
        f"7,{ALICE},{_iso(clock, -20)},Email Opened,\n"
    ).encode()
    rep2 = _import(client, users, cid2, raw_csv).json()
    assert rep2["format"] == "gophish:raw-events-csv"
    assert rep2["imported"]["opened"] == 1

    captured = '{""payload"": {""password"": [""' + CANARY + '""]}}'
    raw_capture = raw_csv + f'7,{ALICE},{_iso(clock, -19)},Submitted Data,"{captured}"\n'.encode()
    assert _import(client, users, cid2, raw_capture).status_code == 422


def test_bad_input_roles_and_membership(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    cid = assemble(client, users, world)
    assert _import(client, users, cid, b"").status_code == 422
    assert _import(client, users, cid, b"a,b\n1,2\n").status_code == 422
    assert _import(client, users, cid, b'{"x": 1}').status_code == 422
    ok = _timeline(clock, (ALICE, "Email Sent", -10))
    assert _import(client, users, cid, ok, who="observer").status_code == 403

    voice = assemble(client, users, world, channel="voice")
    assert _import(client, users, voice, ok).status_code == 422

    lead = users.headers("lead")
    other = client.post(
        "/engagements", json={"name": "Op Foreign", "client_name": "Other"}, headers=lead
    ).json()
    t = client.post(
        f"/engagements/{other['id']}/targets",
        json={"name": "Foreign", "org": "Other", "attributes": {"email": "f@other.example"}},
        headers=lead,
    ).json()
    assert t["id"]
    foreign = client.post(
        f"/norman/engagements/{other['id']}/campaigns",
        json={
            "name": "x",
            "channel": "email",
            "pretext_id": pretext_id(client, users, EMAIL_PRETEXT),
            "recipient_target_ids": [t["id"]],
        },
        headers=lead,
    )
    assert foreign.status_code == 201, foreign.text
    r = _import(client, users, foreign.json()["id"], ok)
    assert r.status_code == 403 and r.json()["detail"]["reason"] == "not_a_member"
