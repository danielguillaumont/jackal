"""Read-only audit routes. There are deliberately no update or delete routes (CLAUDE.md §6)."""

from typing import Any

from fastapi import APIRouter, Depends
from sqlmodel import Session

from app.core import audit, seal
from app.core.db import get_session
from app.core.rbac import any_user
from app.models.user import User
from app.modules.commission import receipts, service
from app.modules.commission.schemas import AuditEventRead, ChainReportRead

router = APIRouter(tags=["audit"])


@router.get("/engagements/{engagement_id}/audit", response_model=list[AuditEventRead])
def audit_log(
    engagement_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> list[AuditEventRead]:
    return service.audit_log(session, engagement_id)


@router.get("/engagements/{engagement_id}/audit/verify", response_model=ChainReportRead)
def verify(
    engagement_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> ChainReportRead:
    service.get_engagement(session, engagement_id)
    r = audit.verify_chain(session, engagement_id)
    return ChainReportRead(
        engagement_id=r.engagement_id,
        valid=r.valid,
        events_checked=r.events_checked,
        first_break_id=r.first_break_id,
        reason=r.reason,
    )


@router.get("/seal/public-key")
def seal_public_key(_: User = Depends(any_user)) -> dict[str, Any]:
    """The Ed25519 key that seals receipts and commissions. Pin it out of band."""
    return seal.public_key_info()


@router.get("/engagements/{engagement_id}/audit/receipt")
def audit_receipt(
    engagement_id: int, user: User = Depends(any_user), session: Session = Depends(get_session)
) -> dict[str, Any]:
    """A sealed copy of the chain's hash inputs, verifiable offline (scripts/verify_receipt.py)."""
    return receipts.audit_receipt(session, user, engagement_id)


@router.get("/commissions/{commission_id}/seal")
def commission_seal(
    commission_id: int, user: User = Depends(any_user), session: Session = Depends(get_session)
) -> dict[str, Any]:
    """The signed commission's authorizing content under an Ed25519 seal."""
    return receipts.commission_seal(session, user, commission_id)
