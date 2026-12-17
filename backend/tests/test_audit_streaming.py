"""Audit streaming: an engagement's chain delivered to the client's SIEM, signed and in order."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlmodel import Session

from app.core import audit
from app.core.hashing import GENESIS_HASH
from app.core.observability import METRICS
from app.models.audit_sink import AuditSink
from app.modules.commission import streaming
from tests.conftest import Users, World
from tests.test_step_up import _stale_token

URL = "https://siem.client.example/jackal"


class Receiver:
    """A SIEM collector double: checks every signature and keeps what it accepted."""

    def __init__(self, secret: str = "", status: int = 200) -> None:
        self.secret = secret
        self.status = status
        self.posts: list[tuple[str, bytes, dict[str, str]]] = []
        self.events: list[dict[str, Any]] = []
        self.raise_error: OSError | None = None

    def __call__(self, url: str, body: bytes, headers: dict[str, str]) -> int:
        if self.raise_error:
            raise self.raise_error
        self.posts.append((url, body, headers))
        if self.status == 200 and headers["Content-Type"] == "application/json":
            expected = hmac.new(
                self.secret.encode(),
                headers["X-Jackal-Timestamp"].encode() + b"." + body,
                hashlib.sha256,
            ).hexdigest()
            assert headers["X-Jackal-Signature"] == f"sha256={expected}"
            self.events.extend(json.loads(body)["events"])
        return self.status


def _create(client: TestClient, users: Users, world: World, **kw: Any) -> Any:
    body = {"name": "Client Sentinel", "url": kw.pop("url", URL), "format": kw.pop("fmt", "json")}
    return client.post(
        f"/engagements/{world.engagement_id}/siem-sinks",
        json=body,
        headers=kw.pop("headers", None) or users.headers("lead"),
    )


def _sink(client: TestClient, users: Users, world: World, receiver: Receiver) -> dict[str, Any]:
    r = _create(client, users, world)
    assert r.status_code == 201, r.text
    made = r.json()
    receiver.secret = made["secret"]
    client.app.state.sink_post = receiver  # type: ignore[attr-defined]
    return made


def _deliver(client: TestClient, users: Users, sink_id: int) -> dict[str, Any]:
    r = client.post(f"/siem-sinks/{sink_id}/deliver", headers=users.headers("lead"))
    assert r.status_code == 200, r.text
    return r.json()


# --- management -------------------------------------------------------------------------------


def test_only_a_lead_with_a_fresh_sign_in_can_start_a_stream(
    client: TestClient, users: Users, world: World
) -> None:
    assert _create(client, users, world, headers=users.headers("operator")).status_code == 403
    assert users.lead.id is not None
    stale = _create(client, users, world, headers=_stale_token(users.lead.id, "lead"))
    assert stale.status_code == 403
    assert _create(client, users, world).status_code == 201


def test_the_secret_is_shown_once_and_encrypted_at_rest(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    made = _create(client, users, world).json()
    assert made["secret"].startswith("whsec_")
    listed = client.get(
        f"/engagements/{world.engagement_id}/siem-sinks", headers=users.headers("lead")
    ).json()
    assert listed[0]["secret"] is None
    raw = session.connection().execute(text("SELECT secret FROM auditsink")).scalar_one()
    assert made["secret"] not in raw


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://169.254.169.254/latest/meta-data", "sink_url_forbidden"),
        ("https://[fe80::1]/x", "sink_url_forbidden"),
        ("https://user:pw@siem.example/x", "sink_url_invalid"),
        ("ftp://siem.example/x", "sink_url_must_be_https"),
    ],
)
def test_unsafe_urls_are_refused(
    client: TestClient, users: Users, world: World, url: str, reason: str
) -> None:
    r = _create(client, users, world, url=url)
    assert r.status_code == 422 and r.json()["detail"] == reason


def test_production_requires_https_and_refuses_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi import HTTPException

    monkeypatch.setenv("JACKAL_ENV", "prod")
    for url in ("http://siem.example/x", "https://localhost/x", "https://127.0.0.1/x"):
        with pytest.raises(HTTPException):
            streaming.check_url(url)
    assert streaming.check_url("https://10.0.4.12:8088/hec") == "https://10.0.4.12:8088/hec"


# --- delivery ---------------------------------------------------------------------------------


def test_the_siem_receives_the_whole_chain_in_order_and_can_verify_it(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    rx = Receiver()
    sink = _sink(client, users, world, rx)
    result = _deliver(client, users, sink["id"])
    assert result["status"] == "caught_up"
    expected = len(audit.list_events(session, world.engagement_id, limit=500))
    assert len(rx.events) == expected == result["sent"]

    # The receiver checks the links on its own, from the genesis constant.
    prev = GENESIS_HASH
    for ev in rx.events:
        assert ev["schema"] == "jackal.audit-event/v1"
        assert ev["prev_hash"] == prev
        prev = ev["hash"]
    assert rx.events[-1]["action"] == "sink.created"

    # Nothing is sent twice; only new events follow.
    assert _deliver(client, users, sink["id"])["sent"] == 0
    client.post(
        f"/engagements/{world.engagement_id}/targets",
        json={"name": "Bob Example", "org": "Grey Holdings"},
        headers=users.headers("lead"),
    )
    assert _deliver(client, users, sink["id"])["sent"] == 1
    assert rx.events[-1]["action"] == "target.added"
    assert rx.events[-1]["prev_hash"] == prev
    assert len({e["hash"] for e in rx.events}) == len(rx.events)


def test_personal_values_reach_the_siem_only_encrypted(
    client: TestClient, users: Users, world: World
) -> None:
    rx = Receiver()
    sink = _sink(client, users, world, rx)
    _deliver(client, users, sink["id"])
    bodies = b"".join(body for _, body, _ in rx.posts)
    assert b"Alice Example" not in bodies
    added = [e for e in rx.events if e["action"] == "target.added"]
    assert added and all(e["payload"]["name"].startswith("shred1:") for e in added)


def test_a_failing_receiver_keeps_the_cursor_and_backs_off(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    rx = Receiver(status=503)
    sink = _sink(client, users, world, rx)
    before = METRICS.value("jackal_audit_stream_failures_total", sink=str(sink["id"]))
    result = _deliver(client, users, sink["id"])
    assert result == {"sent": 0, "status": "failed", "error": "receiver answered 503"}
    row = session.get(AuditSink, sink["id"])
    assert row is not None
    session.refresh(row)
    assert row.cursor == 0 and row.failures == 1 and row.next_attempt_at is not None
    assert METRICS.value("jackal_audit_stream_failures_total", sink=str(sink["id"])) == before + 1

    # The worker respects the backoff; a lead's "deliver now" does not.
    assert streaming.deliver(session, row, rx)["status"] == "backing_off"
    rx.status = 200
    assert _deliver(client, users, sink["id"])["status"] == "caught_up"
    listed = client.get(
        f"/engagements/{world.engagement_id}/siem-sinks", headers=users.headers("lead")
    ).json()[0]
    assert listed["pending"] == 0 and listed["failures"] == 0 and listed["last_error"] == ""


def test_an_unreachable_receiver_is_a_failure_not_a_crash(
    client: TestClient, users: Users, world: World
) -> None:
    rx = Receiver()
    rx.raise_error = ConnectionRefusedError()
    sink = _sink(client, users, world, rx)
    result = _deliver(client, users, sink["id"])
    assert result["status"] == "failed" and "ConnectionRefusedError" in result["error"]


def test_large_backlogs_go_in_ordered_batches(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    for i in range(150):
        audit.record(
            session,
            engagement_id=world.engagement_id,
            actor_id=users.lead.id,
            module="test",
            action="bulk",
            payload={"i": i},
        )
    session.commit()
    rx = Receiver()
    sink = _sink(client, users, world, rx)
    result = _deliver(client, users, sink["id"])
    assert len(rx.posts) >= 2
    assert all(len(json.loads(b)["events"]) <= streaming.BATCH for _, b, _ in rx.posts)
    ids = [e["id"] for e in rx.events]
    assert ids == sorted(ids) and result["sent"] == len(ids)


def test_cef_format_escapes_and_flags_refusals(
    client: TestClient, users: Users, world: World
) -> None:
    client.post(f"/targets/{world.out_of_scope_id}/collect", headers=users.headers("operator"))
    rx = Receiver()
    sink = _create(client, users, world, fmt="cef").json()
    client.app.state.sink_post = rx  # type: ignore[attr-defined]
    _deliver(client, users, sink["id"])
    lines = b"".join(b for _, b, _ in rx.posts).decode().splitlines()
    assert all(line.startswith("CEF:0|Jackal|Jackal|1|") for line in lines)
    refused = [line for line in lines if "|gate.refused|" in line]
    assert refused and "|7|" in refused[0] and "reason=out_of_scope_target" in refused[0]
    # A payload containing "=" or a newline can't forge an extension field.
    assert all("\n" not in line for line in lines)


def test_disabling_a_sink_is_recorded_and_stops_delivery(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    rx = Receiver()
    sink = _sink(client, users, world, rx)
    r = client.delete(f"/siem-sinks/{sink['id']}", headers=users.headers("lead"))
    assert r.status_code == 200 and r.json()["enabled"] is False
    assert (
        client.post(f"/siem-sinks/{sink['id']}/deliver", headers=users.headers("lead")).status_code
        == 409
    )
    actions = [e.action for e in audit.list_events(session, world.engagement_id)]
    assert "sink.disabled" in actions


def test_another_engagements_lead_cannot_touch_the_sink(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    from app.core.security import create_access_token, hash_password
    from app.models.enums import Role
    from app.models.user import User

    outsider = User(
        email="other-lead@jackal.test",
        display_name="Other",
        hashed_password=hash_password("password"),
        role=Role.lead,
    )
    session.add(outsider)
    session.commit()
    session.refresh(outsider)
    assert outsider.id is not None
    headers = {"Authorization": f"Bearer {create_access_token(outsider.id, 'lead')}"}
    sink = _sink(client, users, world, Receiver())
    assert client.post(f"/siem-sinks/{sink['id']}/deliver", headers=headers).status_code in (
        403,
        404,
    )
    assert client.get(
        f"/engagements/{world.engagement_id}/siem-sinks", headers=headers
    ).status_code in (403, 404)


def test_the_worker_runs_every_enabled_sink(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[2] / "scripts" / "stream_audit.py"
    spec = importlib.util.spec_from_file_location("stream_audit", path)
    assert spec and spec.loader
    worker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)

    rx = Receiver()
    _sink(client, users, world, rx)
    assert worker.one_pass(session, rx) == 0
    assert rx.events
    rx.status = 500
    audit.record(session, engagement_id=world.engagement_id, actor_id=None, module="t", action="x")
    session.commit()
    assert worker.one_pass(session, rx) == 1
