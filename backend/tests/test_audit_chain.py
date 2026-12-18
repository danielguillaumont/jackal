"""The hash-chained audit log: verifies clean, detects tampering, and is append-only (§6)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlmodel import Session, select

from app.core.audit import AuditImmutableError
from app.core.hashing import GENESIS_HASH
from app.models.audit import AuditEvent
from tests.conftest import Users, World


def verify(client: TestClient, users: Users, engagement_id: int) -> dict:
    r = client.get(f"/engagements/{engagement_id}/audit/verify", headers=users.headers("observer"))
    assert r.status_code == 200
    return r.json()


def test_chain_verifies(client: TestClient, users: Users, world: World) -> None:
    report = verify(client, users, world.engagement_id)
    assert report["valid"] is True
    assert report["events_checked"] >= 5  # created, 2 targets, drafted, signed


def test_chain_links_from_genesis(client: TestClient, users: Users, world: World) -> None:
    events = client.get(
        f"/engagements/{world.engagement_id}/audit", headers=users.headers("lead")
    ).json()
    events.reverse()  # API returns newest first
    assert events[0]["prev_hash"] == GENESIS_HASH
    for prev, cur in zip(events, events[1:], strict=False):
        assert cur["prev_hash"] == prev["hash"]


def test_tampered_payload_detected(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    target = session.exec(select(AuditEvent).order_by(AuditEvent.id)).all()[2]  # type: ignore[arg-type]
    session.execute(
        text("UPDATE auditevent SET payload_json = :p WHERE id = :id"),
        {"p": '{"name": "forged"}', "id": target.id},
    )
    session.commit()
    report = verify(client, users, world.engagement_id)
    assert report["valid"] is False
    assert report["first_break_id"] == target.id
    assert report["reason"] == "payload_tampered"


def test_tampered_action_detected(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    target = session.exec(select(AuditEvent).order_by(AuditEvent.id)).all()[1]  # type: ignore[arg-type]
    session.execute(
        text("UPDATE auditevent SET action = 'nothing.to.see' WHERE id = :id"),
        {"id": target.id},
    )
    session.commit()
    report = verify(client, users, world.engagement_id)
    assert report == {
        "engagement_id": world.engagement_id,
        "valid": False,
        "events_checked": 2,
        "first_break_id": target.id,
        "reason": "hash_mismatch",
    }


def test_deleted_row_detected(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    rows = session.exec(select(AuditEvent).order_by(AuditEvent.id)).all()  # type: ignore[arg-type]
    session.execute(text("DELETE FROM auditevent WHERE id = :id"), {"id": rows[1].id})
    session.commit()
    report = verify(client, users, world.engagement_id)
    assert report["valid"] is False
    assert report["first_break_id"] == rows[2].id
    assert report["reason"] == "prev_hash_mismatch"


def test_orm_refuses_update_and_delete(world: World, session: Session) -> None:
    ev = session.exec(select(AuditEvent)).first()
    assert ev is not None
    ev.action = "rewritten"
    session.add(ev)
    with pytest.raises(AuditImmutableError):
        session.commit()
    session.rollback()

    ev = session.exec(select(AuditEvent)).first()
    session.delete(ev)
    with pytest.raises(AuditImmutableError):
        session.commit()


def test_no_mutating_audit_routes(client: TestClient) -> None:
    paths = client.get("/openapi.json").json()["paths"]
    for path, ops in paths.items():
        if "/audit" in path:
            assert set(ops) <= {"get"}, f"{path} exposes {set(ops)}"


def test_chain_cannot_fork(client: TestClient, world: World, session: Session) -> None:
    """Two writers (say, two API replicas) that read the same chain tip can't both append after
    it: the second insert is refused instead of silently branching the log."""
    from sqlalchemy.exc import IntegrityError

    from app.core.hashing import payload_hash

    tip = session.exec(
        select(AuditEvent)
        .where(AuditEvent.engagement_id == world.engagement_id)
        .order_by(AuditEvent.id.desc())  # type: ignore[union-attr]
    ).first()
    assert tip is not None
    session.add(
        AuditEvent(
            engagement_id=world.engagement_id,
            module="test",
            action="forked",
            payload_json={},
            payload_hash=payload_hash({}),
            prev_hash=tip.prev_hash,  # the tip a racing writer would have read
            hash="0" * 64,
        )
    )
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()


def test_concurrent_writers_append_in_turn(engine, world: World) -> None:  # type: ignore[no-untyped-def]
    """On PostgreSQL a second writer waits for the first to commit, then appends after it."""
    import threading

    from app.core import audit

    if engine.dialect.name == "sqlite":
        pytest.skip("row locks are a PostgreSQL behaviour; SQLite serialises writers itself")
    eid = world.engagement_id
    with Session(engine) as first:
        audit.record(first, engagement_id=eid, actor_id=None, module="test", action="one")
        done = threading.Event()

        def second_writer() -> None:
            with Session(engine) as second:
                audit.record(second, engagement_id=eid, actor_id=None, module="test", action="two")
                second.commit()
            done.set()

        t = threading.Thread(target=second_writer)
        t.start()
        assert not done.wait(0.5)  # blocked on the first writer's lock
        first.commit()
    t.join(10)
    assert done.is_set()
    with Session(engine) as s:
        assert audit.verify_chain(s, eid).valid
