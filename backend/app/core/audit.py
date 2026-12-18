"""Hash-chained, append-only audit log (CLAUDE.md §6).

Every operational action — and every refusal — is written through `record()`. Each event's
hash covers the previous event's hash, so editing or deleting any row breaks the chain from
that point on, which `verify_chain()` reports.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import event, func
from sqlalchemy.orm import Mapper
from sqlmodel import Session, col, select

from app.core import seal
from app.core.clock import utcnow
from app.core.hashing import GENESIS_HASH, chain_hash, payload_hash
from app.core.observability import METRICS
from app.models.audit import AuditCheckpoint, AuditEvent
from app.models.engagement import Engagement


class AuditImmutableError(RuntimeError):
    """Raised if application code tries to update or delete an audit event or checkpoint."""


@event.listens_for(AuditEvent, "before_update")
def _forbid_update(_mapper: Mapper[Any], _conn: Any, _target: AuditEvent) -> None:
    raise AuditImmutableError("AuditEvent is append-only")


@event.listens_for(AuditEvent, "before_delete")
def _forbid_delete(_mapper: Mapper[Any], _conn: Any, _target: AuditEvent) -> None:
    raise AuditImmutableError("AuditEvent is append-only")


@event.listens_for(AuditCheckpoint, "before_update")
def _forbid_cp_update(_mapper: Mapper[Any], _conn: Any, _target: AuditCheckpoint) -> None:
    raise AuditImmutableError("AuditCheckpoint is append-only")


@event.listens_for(AuditCheckpoint, "before_delete")
def _forbid_cp_delete(_mapper: Mapper[Any], _conn: Any, _target: AuditCheckpoint) -> None:
    raise AuditImmutableError("AuditCheckpoint is append-only")


def _actor_str(actor_id: int | None) -> str:
    return str(actor_id) if actor_id is not None else "system"


def compute_event_hash(ev: AuditEvent) -> str:
    return chain_hash(
        ev.prev_hash,
        _actor_str(ev.actor_id),
        ev.module,
        ev.action,
        ev.payload_hash,
        ev.created_at.isoformat(),
    )


def last_hash(session: Session, engagement_id: int) -> str:
    last = session.exec(
        select(AuditEvent)
        .where(AuditEvent.engagement_id == engagement_id)
        .order_by(col(AuditEvent.id).desc())
        .limit(1)
    ).first()
    return last.hash if last else GENESIS_HASH


def _lock_chain(session: Session, engagement_id: int) -> None:
    if session.get_bind().dialect.name != "sqlite":
        session.execute(
            select(Engagement.id).where(Engagement.id == engagement_id).with_for_update()
        )


def record(
    session: Session,
    *,
    engagement_id: int,
    actor_id: int | None,
    module: str,
    action: str,
    payload: dict[str, Any] | None = None,
    commit: bool = False,
) -> AuditEvent:
    """Append an event to the engagement's chain. Flushes so the id/hash are available.

    On PostgreSQL the engagement row is locked first, so concurrent writers (other requests, other
    API replicas) append one after another instead of racing for the same chain tip. The unique
    (engagement_id, prev_hash) index is the backstop on every database."""
    body = payload or {}
    _lock_chain(session, engagement_id)
    ev = AuditEvent(
        engagement_id=engagement_id,
        actor_id=actor_id,
        module=module,
        action=action,
        payload_json=body,
        payload_hash=payload_hash(body),
        prev_hash=last_hash(session, engagement_id),
        created_at=utcnow(),
        hash="",
    )
    ev.hash = compute_event_hash(ev)
    session.add(ev)
    METRICS.inc("jackal_audit_events_total", {"module": module})
    if commit:
        session.commit()
        session.refresh(ev)
    else:
        session.flush()
    return ev


@dataclass
class ChainReport:
    engagement_id: int
    valid: bool
    events_checked: int
    first_break_id: int | None = None
    reason: str | None = None


def verify_chain(session: Session, engagement_id: int) -> ChainReport:
    """Recompute every hash in order and report the first break, if any."""
    events = session.exec(
        select(AuditEvent)
        .where(AuditEvent.engagement_id == engagement_id)
        .order_by(col(AuditEvent.id))
        .execution_options(populate_existing=True)
    ).all()
    expected_prev = GENESIS_HASH
    for i, ev in enumerate(events):
        if ev.prev_hash != expected_prev:
            return ChainReport(engagement_id, False, i + 1, ev.id, "prev_hash_mismatch")
        if payload_hash(ev.payload_json) != ev.payload_hash:
            return ChainReport(engagement_id, False, i + 1, ev.id, "payload_tampered")
        if compute_event_hash(ev) != ev.hash:
            return ChainReport(engagement_id, False, i + 1, ev.id, "hash_mismatch")
        expected_prev = ev.hash
    return ChainReport(engagement_id, True, len(events))


def list_events(
    session: Session, engagement_id: int, limit: int | None = None, offset: int = 0
) -> list[AuditEvent]:
    """Newest-first page of events. `limit` is clamped to the configured max page size (DoS
    guard); the default is that maximum."""
    from app.core.config import get_settings

    cap = get_settings().max_page_size
    size = cap if limit is None else max(1, min(limit, cap))
    return list(
        session.exec(
            select(AuditEvent)
            .where(AuditEvent.engagement_id == engagement_id)
            .order_by(col(AuditEvent.id).desc())
            .offset(max(0, offset))
            .limit(size)
        ).all()
    )


# --- sealed checkpoints (THREAT_MODEL §4 Tampering) ------------------------

CHECKPOINT_TYPE = "jackal-audit-checkpoint"


def last_checkpoint(session: Session, engagement_id: int) -> AuditCheckpoint | None:
    return session.exec(
        select(AuditCheckpoint)
        .where(AuditCheckpoint.engagement_id == engagement_id)
        .order_by(col(AuditCheckpoint.id).desc())
        .limit(1)
    ).first()


def list_checkpoints(session: Session, engagement_id: int) -> list[AuditCheckpoint]:
    return list(
        session.exec(
            select(AuditCheckpoint)
            .where(AuditCheckpoint.engagement_id == engagement_id)
            .order_by(col(AuditCheckpoint.id))
        ).all()
    )


def _chain_tip(session: Session, engagement_id: int) -> tuple[int | None, str, int]:
    """Return (through_event_id, tip_hash, event_count) for the engagement's current chain."""
    events = session.exec(
        select(AuditEvent)
        .where(AuditEvent.engagement_id == engagement_id)
        .order_by(col(AuditEvent.id))
    ).all()
    if not events:
        return None, GENESIS_HASH, 0
    tip = events[-1]
    return tip.id, tip.hash, len(events)


def create_checkpoint(
    session: Session, engagement_id: int, actor_id: int | None
) -> AuditCheckpoint:
    """Seal the current chain tip. The creation itself is then recorded as an audit event (which
    the *next* checkpoint will cover)."""
    through, tip_hash, count = _chain_tip(session, engagement_id)
    prev = last_checkpoint(session, engagement_id)
    prev_sig = prev.sealed_json["seal"]["signature"] if prev else GENESIS_HASH
    doc = {
        "type": CHECKPOINT_TYPE,
        "engagement_id": engagement_id,
        "through_event_id": through,
        "event_count": count,
        "tip_hash": tip_hash,
        "prev_checkpoint_signature": prev_sig,
        "created_at": utcnow().isoformat(),
    }
    sealed = seal.seal(doc)
    cp = AuditCheckpoint(
        engagement_id=engagement_id,
        through_event_id=through,
        event_count=count,
        tip_hash=tip_hash,
        prev_checkpoint_sig=prev_sig,
        sealed_json=sealed,
    )
    session.add(cp)
    session.flush()
    record(
        session,
        engagement_id=engagement_id,
        actor_id=actor_id,
        module="audit",
        action="checkpoint.created",
        payload={
            "checkpoint_id": cp.id,
            "through_event_id": through,
            "event_count": count,
            "tip_hash": tip_hash,
        },
    )
    session.commit()
    session.refresh(cp)
    return cp


@dataclass
class CheckpointReport:
    engagement_id: int
    valid: bool
    chain_valid: bool
    checkpoints_checked: int
    first_bad_checkpoint_id: int | None = None
    reason: str | None = None


def verify_checkpoints(
    session: Session, engagement_id: int, trusted_public_key: str | None = None
) -> CheckpointReport:
    """Verify the event chain AND every sealed checkpoint against a trusted public key.

    Defaults to the server's current public key, so a checkpoint re-sealed with a foreign key (a
    DB attacker's own) fails. A wholesale rewrite changes event hashes, so an older checkpoint's
    sealed `tip_hash` no longer matches the live event — and the attacker cannot forge a new seal.
    """
    key = trusted_public_key or seal.public_key_info()["public_key"]
    chain = verify_chain(session, engagement_id)
    checkpoints = list_checkpoints(session, engagement_id)

    def bad(cp_id: int | None, reason: str) -> CheckpointReport:
        return CheckpointReport(engagement_id, False, chain.valid, len(checkpoints), cp_id, reason)

    for cp in checkpoints:
        s = cp.sealed_json
        if not seal.verify(s, key):
            return bad(cp.id, "seal_invalid")
        # The stored columns must match the sealed body (no tweaking a row around the seal).
        if (
            s.get("tip_hash") != cp.tip_hash
            or s.get("through_event_id") != cp.through_event_id
            or s.get("event_count") != cp.event_count
        ):
            return bad(cp.id, "checkpoint_tampered")
        # Cross-check the sealed tip against the live chain (detects rewrite/deletion).
        if cp.through_event_id is None:
            if cp.event_count != 0:
                return bad(cp.id, "count_mismatch")
            continue
        ev = session.get(AuditEvent, cp.through_event_id)
        if ev is None or ev.hash != cp.tip_hash:
            return bad(cp.id, "tip_mismatch")
        actual = session.exec(
            select(func.count())
            .select_from(AuditEvent)
            .where(
                AuditEvent.engagement_id == engagement_id,
                col(AuditEvent.id) <= cp.through_event_id,
            )
        ).one()
        if int(actual) != cp.event_count:
            return bad(cp.id, "count_mismatch")

    return CheckpointReport(engagement_id, chain.valid, chain.valid, len(checkpoints), None, None)
