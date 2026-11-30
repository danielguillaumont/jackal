"""Hash-chained, append-only audit log (CLAUDE.md §6).

Every operational action — and every refusal — is written through `record()`. Each event's
hash covers the previous event's hash, so editing or deleting any row breaks the chain from
that point on, which `verify_chain()` reports.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import event
from sqlalchemy.orm import Mapper
from sqlmodel import Session, col, select

from app.core.clock import utcnow
from app.core.hashing import GENESIS_HASH, chain_hash, payload_hash
from app.models.audit import AuditEvent


class AuditImmutableError(RuntimeError):
    """Raised if application code tries to update or delete an audit event."""


@event.listens_for(AuditEvent, "before_update")
def _forbid_update(_mapper: Mapper[Any], _conn: Any, _target: AuditEvent) -> None:
    raise AuditImmutableError("AuditEvent is append-only")


@event.listens_for(AuditEvent, "before_delete")
def _forbid_delete(_mapper: Mapper[Any], _conn: Any, _target: AuditEvent) -> None:
    raise AuditImmutableError("AuditEvent is append-only")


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
    """Append an event to the engagement's chain. Flushes so the id/hash are available."""
    body = payload or {}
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


def list_events(session: Session, engagement_id: int, limit: int = 500) -> list[AuditEvent]:
    return list(
        session.exec(
            select(AuditEvent)
            .where(AuditEvent.engagement_id == engagement_id)
            .order_by(col(AuditEvent.id).desc())
            .limit(limit)
        ).all()
    )
