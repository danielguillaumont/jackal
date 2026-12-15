"""Read-only audit routes. There are deliberately no update or delete routes (CLAUDE.md §6)."""

from typing import Any

from fastapi import APIRouter, Depends
from sqlmodel import Session

from app.core import access, audit, seal
from app.core.db import get_session
from app.core.rbac import any_user, get_current_user, lead_only
from app.models.audit import AuditCheckpoint
from app.models.user import User
from app.modules.commission import receipts, service
from app.modules.commission.schemas import (
    AuditEventRead,
    ChainReportRead,
    CheckpointRead,
    CheckpointVerifyRead,
)


def _to_checkpoint_read(cp: AuditCheckpoint) -> CheckpointRead:
    assert cp.id is not None
    return CheckpointRead(
        id=cp.id,
        engagement_id=cp.engagement_id,
        through_event_id=cp.through_event_id,
        event_count=cp.event_count,
        tip_hash=cp.tip_hash,
        created_at=cp.created_at,
        dev_key=bool(cp.sealed_json.get("seal", {}).get("dev_key", True)),
        sealed=cp.sealed_json,
    )


router = APIRouter(tags=["audit"])


@router.get("/engagements/{engagement_id}/audit", response_model=list[AuditEventRead])
def audit_log(
    engagement_id: int = Depends(access.require_engagement_access),
    limit: int | None = None,
    offset: int = 0,
    session: Session = Depends(get_session),
) -> list[AuditEventRead]:
    """Newest-first page of audit events. `limit` is clamped to the server's max page size."""
    return service.audit_log(session, engagement_id, limit=limit, offset=offset)


@router.get("/engagements/{engagement_id}/audit/verify", response_model=ChainReportRead)
def verify(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> ChainReportRead:
    r = audit.verify_chain(session, engagement_id)
    return ChainReportRead(
        engagement_id=r.engagement_id,
        valid=r.valid,
        events_checked=r.events_checked,
        first_break_id=r.first_break_id,
        reason=r.reason,
    )


@router.post(
    "/engagements/{engagement_id}/checkpoints", response_model=CheckpointRead, status_code=201
)
def create_checkpoint(
    user: User = Depends(lead_only),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> CheckpointRead:
    """Seal the current audit-chain tip under Jackal's Ed25519 key. Lead-only, append-only.

    This is the anti-rewrite anchor (THREAT_MODEL §4): export the sealed block out of band and a
    later database rewrite is detectable offline against Jackal's public key, even by a party that
    never reaches the server. Not an operation against a target, so it does not go through the gate.
    """
    cp = audit.create_checkpoint(session, engagement_id, user.id)
    return _to_checkpoint_read(cp)


@router.get("/engagements/{engagement_id}/checkpoints", response_model=list[CheckpointRead])
def list_checkpoints(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> list[CheckpointRead]:
    return [_to_checkpoint_read(cp) for cp in audit.list_checkpoints(session, engagement_id)]


@router.get("/engagements/{engagement_id}/checkpoints/verify", response_model=CheckpointVerifyRead)
def verify_checkpoints(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> CheckpointVerifyRead:
    """Verify the chain and every sealed checkpoint against the server's current public key."""
    r = audit.verify_checkpoints(session, engagement_id)
    return CheckpointVerifyRead(
        engagement_id=r.engagement_id,
        valid=r.valid,
        chain_valid=r.chain_valid,
        checkpoints_checked=r.checkpoints_checked,
        first_bad_checkpoint_id=r.first_bad_checkpoint_id,
        reason=r.reason,
    )


@router.get("/seal/public-key")
def seal_public_key(_: User = Depends(any_user)) -> dict[str, Any]:
    """The Ed25519 key that seals receipts and commissions. Pin it out of band."""
    return seal.public_key_info()


@router.get("/engagements/{engagement_id}/audit/receipt")
def audit_receipt(
    user: User = Depends(get_current_user),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    """A sealed copy of the chain's hash inputs, verifiable offline (scripts/verify_receipt.py)."""
    return receipts.audit_receipt(session, user, engagement_id)


@router.get("/commissions/{commission_id}/seal")
def commission_seal(
    commission_id: int,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    """The signed commission's authorizing content under an Ed25519 seal."""
    access.assert_member(
        session, user, service.get_commission(session, commission_id).engagement_id
    )
    return receipts.commission_seal(session, user, commission_id)
