"""Read-only audit routes. There are deliberately no update or delete routes (CLAUDE.md §6)."""

from fastapi import APIRouter, Depends
from sqlmodel import Session

from app.core import audit
from app.core.db import get_session
from app.core.rbac import any_user
from app.models.user import User
from app.modules.commission import service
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
