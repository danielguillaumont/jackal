"""Sealed, offline-verifiable exports: the audit receipt and the commission seal.

An audit receipt carries every event's hash inputs (not the payloads, which stay in Jackal), so
a client can recompute the whole chain and check the Ed25519 seal with `scripts/verify_receipt.py`
and nothing else. A commission seal is the signed commission's authorizing content under the
same key: proof of what was authorized, checkable without the server.

Issuing either is audited. The receipt is built before its own issuance event is written, so the
next receipt's chain includes that event.
"""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException
from sqlmodel import Session, col, select

from app.core import audit, seal
from app.core.clock import utcnow
from app.core.hashing import GENESIS_HASH
from app.models.audit import AuditEvent
from app.models.enums import CommissionStatus
from app.models.user import User
from app.modules.commission import service, signing

RECEIPT_KIND = "jackal.audit-receipt/v1"
COMMISSION_KIND = "jackal.commission-seal/v1"
HASH_FORMULA = "sha256(prev_hash|actor|module|action|payload_hash|created_at)"


def _event_row(ev: AuditEvent) -> dict[str, Any]:
    return {
        "id": ev.id,
        "prev_hash": ev.prev_hash,
        "hash": ev.hash,
        "actor": str(ev.actor_id) if ev.actor_id is not None else "system",
        "module": ev.module,
        "action": ev.action,
        "payload_hash": ev.payload_hash,
        "created_at": ev.created_at.isoformat(),
    }


def build_receipt_document(
    session: Session, engagement_id: int, issued_by: int | None
) -> dict[str, Any]:
    """Build and seal an audit receipt WITHOUT writing an audit event (pure snapshot).

    Used both by `audit_receipt` (which then records issuance) and by the evidence bundle (which
    records its own single export event)."""
    eng = service.get_engagement(session, engagement_id)
    events = session.exec(
        select(AuditEvent)
        .where(AuditEvent.engagement_id == engagement_id)
        .order_by(col(AuditEvent.id))
        .execution_options(populate_existing=True)
    ).all()
    report = audit.verify_chain(session, engagement_id)
    return seal.seal(
        {
            "kind": RECEIPT_KIND,
            "issued_at": utcnow().isoformat(),
            "issued_by": issued_by,
            "engagement": {"id": eng.id, "name": eng.name, "client_name": eng.client_name},
            "chain": {
                "genesis": GENESIS_HASH,
                "hash_formula": HASH_FORMULA,
                "valid": report.valid,
                "events": len(events),
                "head_hash": events[-1].hash if events else GENESIS_HASH,
            },
            "events": [_event_row(ev) for ev in events],
        }
    )


def audit_receipt(session: Session, actor: User, engagement_id: int) -> dict[str, Any]:
    receipt = build_receipt_document(session, engagement_id, actor.id)
    audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module="commission",
        action="audit.receipt_issued",
        payload={
            "events": receipt["chain"]["events"],
            "head_hash": receipt["chain"]["head_hash"],
            "key_id": receipt["seal"]["key_id"],
        },
        commit=True,
    )
    return receipt


def build_commission_seal_document(c: Any) -> dict[str, Any]:
    """Seal a signed commission's authorizing content WITHOUT writing an audit event."""
    return seal.seal(
        {
            "kind": COMMISSION_KIND,
            "issued_at": utcnow().isoformat(),
            "commission": signing.signing_payload(c),
            "status": c.status.value,
            "kill_switch_engaged": c.kill_switch_engaged,
            "hmac_signature": c.signature_hash,
        }
    )


def commission_seal(session: Session, actor: User, commission_id: int) -> dict[str, Any]:
    c = service.get_commission(session, commission_id)
    if c.status == CommissionStatus.draft or c.signature_hash is None:
        raise HTTPException(status_code=409, detail="commission_not_signed")
    sealed = build_commission_seal_document(c)
    audit.record(
        session,
        engagement_id=c.engagement_id,
        actor_id=actor.id,
        module="commission",
        action="commission.sealed",
        payload={"commission_id": c.id, "key_id": sealed["seal"]["key_id"]},
        commit=True,
    )
    return sealed
