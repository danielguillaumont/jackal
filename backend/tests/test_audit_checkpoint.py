"""Ed25519-sealed audit checkpoints: the anti-rewrite anchor (THREAT_MODEL §4 Tampering)."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlmodel import Session, select

from app.core import audit, seal
from app.models.audit import AuditEvent
from tests.conftest import Users, World


def _create(client: TestClient, users: Users, eid: int) -> dict:
    r = client.post(f"/engagements/{eid}/checkpoints", headers=users.headers("lead"))
    assert r.status_code == 201, r.text
    return r.json()


def _verify(client: TestClient, users: Users, eid: int) -> dict:
    r = client.get(f"/engagements/{eid}/checkpoints/verify", headers=users.headers("observer"))
    assert r.status_code == 200, r.text
    return r.json()


def test_create_is_lead_only(client: TestClient, users: Users, world: World) -> None:
    assert (
        client.post(
            f"/engagements/{world.engagement_id}/checkpoints", headers=users.headers("operator")
        ).status_code
        == 403
    )


def test_checkpoint_seals_the_tip_and_verifies(
    client: TestClient, users: Users, world: World
) -> None:
    cp = _create(client, users, world.engagement_id)
    assert cp["event_count"] >= 5
    assert cp["sealed"]["seal"]["algorithm"] == "Ed25519"
    # The sealed block verifies with the embedded (and the server's) public key.
    assert seal.verify(cp["sealed"]) is True
    report = _verify(client, users, world.engagement_id)
    assert report["valid"] is True and report["chain_valid"] is True
    assert report["checkpoints_checked"] == 1


def test_checkpoint_creation_is_itself_audited(
    client: TestClient, users: Users, world: World
) -> None:
    _create(client, users, world.engagement_id)
    events = client.get(
        f"/engagements/{world.engagement_id}/audit", headers=users.headers("lead")
    ).json()
    assert any(e["action"] == "checkpoint.created" for e in events)


def test_checkpoints_chain_to_each_other(client: TestClient, users: Users, world: World) -> None:
    c1 = _create(client, users, world.engagement_id)
    c2 = _create(client, users, world.engagement_id)
    assert c2["sealed"]["prev_checkpoint_signature"] == c1["sealed"]["seal"]["signature"]
    assert c2["event_count"] > c1["event_count"]  # c1's own creation event is now covered


def test_rewrite_after_checkpoint_is_detected(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    """A DB attacker rewrites an event and re-hashes the whole chain so verify_chain passes —
    the sealed checkpoint still catches it, because the tip hash no longer matches the seal."""
    _create(client, users, world.engagement_id)

    # Forge an event and recompute every subsequent chain hash (what a capable attacker does).
    events = session.exec(select(AuditEvent).order_by(AuditEvent.id)).all()  # type: ignore[arg-type]
    victim = events[1]
    session.execute(
        text("UPDATE auditevent SET payload_json = :p, payload_hash = :h WHERE id = :id"),
        {
            "p": '{"name": "forged"}',
            "h": audit.payload_hash({"name": "forged"}),
            "id": victim.id,
        },
    )
    session.commit()
    # Recompute the chain forward so the plain hash chain is internally consistent again. Compute
    # from each row's stable fields plus the running prev_hash (cache-free: no ORM re-read).
    from app.core.hashing import GENESIS_HASH, chain_hash

    session.expire_all()
    rows = session.exec(select(AuditEvent).order_by(AuditEvent.id)).all()  # type: ignore[arg-type]
    prev = GENESIS_HASH
    for ev in rows:
        actor = str(ev.actor_id) if ev.actor_id is not None else "system"
        new_hash = chain_hash(
            prev, actor, ev.module, ev.action, ev.payload_hash, ev.created_at.isoformat()
        )
        session.execute(
            text("UPDATE auditevent SET prev_hash = :pv, hash = :h WHERE id = :id"),
            {"pv": prev, "h": new_hash, "id": ev.id},
        )
        prev = new_hash
    session.commit()

    # The plain chain now "verifies"...
    chain = client.get(
        f"/engagements/{world.engagement_id}/audit/verify", headers=users.headers("lead")
    ).json()
    assert chain["valid"] is True
    # ...but the sealed checkpoint does not: the tip hash it sealed no longer matches.
    report = _verify(client, users, world.engagement_id)
    assert report["valid"] is False
    assert report["reason"] in {"tip_mismatch", "checkpoint_tampered", "seal_invalid"}


def test_tampered_checkpoint_row_is_detected(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    _create(client, users, world.engagement_id)
    session.execute(text("UPDATE auditcheckpoint SET tip_hash = '0'"))
    session.commit()
    report = _verify(client, users, world.engagement_id)
    assert report["valid"] is False
    assert report["reason"] in {"checkpoint_tampered", "tip_mismatch"}


def test_checkpoints_are_not_mutating_audit_routes(client: TestClient) -> None:
    # The checkpoint paths deliberately avoid '/audit' so §6's no-mutating-audit-route rule holds.
    for path in client.get("/openapi.json").json()["paths"]:
        if "/audit" in path:
            assert "checkpoint" not in path
