"""Commission routes: draft, sign, kill switch, revoke — plus the gate probe."""

from datetime import datetime

from fastapi import APIRouter, Depends
from sqlmodel import Session

from app.core import access
from app.core.clock import get_now
from app.core.db import get_session
from app.core.rbac import get_current_user, lead_only, require_recent_auth, writer
from app.middleware.gate import OPERATIONAL, authorize
from app.models.user import User
from app.modules.commission import service
from app.modules.commission.schemas import (
    CommissionCreate,
    CommissionRead,
    GateCheckRequest,
    GateCheckResponse,
    KillSwitchRequest,
)

router = APIRouter(tags=["commissions"])


@router.get("/engagements/{engagement_id}/commissions", response_model=list[CommissionRead])
def list_commissions(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> list[CommissionRead]:
    return [
        service.to_commission_read(session, c)
        for c in service.list_commissions(session, engagement_id)
    ]


@router.post(
    "/engagements/{engagement_id}/commissions", response_model=CommissionRead, status_code=201
)
def draft_commission(
    body: CommissionCreate,
    user: User = Depends(writer),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> CommissionRead:
    c = service.draft_commission(session, user, engagement_id, body)
    return service.to_commission_read(session, c)


def _commission_member(commission_id: int, user: User, session: Session) -> None:
    access.assert_member(
        session, user, service.get_commission(session, commission_id).engagement_id
    )


@router.get("/commissions/{commission_id}", response_model=CommissionRead)
def get_commission(
    commission_id: int,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> CommissionRead:
    _commission_member(commission_id, user, session)
    return service.to_commission_read(session, service.get_commission(session, commission_id))


@router.post("/commissions/{commission_id}/sign", response_model=CommissionRead)
def sign_commission(
    commission_id: int, user: User = Depends(lead_only), session: Session = Depends(get_session)
) -> CommissionRead:
    _commission_member(commission_id, user, session)
    c = service.sign_commission(session, user, commission_id)
    return service.to_commission_read(session, c)


@router.post("/commissions/{commission_id}/kill-switch", response_model=CommissionRead)
def kill_switch(
    commission_id: int,
    body: KillSwitchRequest,
    user: User = Depends(lead_only),
    session: Session = Depends(get_session),
) -> CommissionRead:
    _commission_member(commission_id, user, session)
    c = service.set_kill_switch(session, user, commission_id, body.engaged)
    return service.to_commission_read(session, c)


@router.post("/commissions/{commission_id}/revoke", response_model=CommissionRead)
def revoke_commission(
    commission_id: int,
    user: User = Depends(lead_only),
    _step_up: User = Depends(require_recent_auth),
    session: Session = Depends(get_session),
) -> CommissionRead:
    # Revoking a commission is terminal and hard to undo: require step-up (a fresh login).
    _commission_member(commission_id, user, session)
    c = service.revoke_commission(session, user, commission_id)
    return service.to_commission_read(session, c)


@router.post("/gate/check", response_model=GateCheckResponse, openapi_extra=OPERATIONAL)
def gate_check(
    body: GateCheckRequest,
    user: User = Depends(writer),
    session: Session = Depends(get_session),
    now: datetime = Depends(get_now),
) -> GateCheckResponse:
    """Probe the gate for (target, channel) without performing an operation.

    The decision is still audited: a pass as `gate.probe`, a refusal as `gate.refused`.
    """
    gp = authorize(
        session,
        target_id=body.target_id,
        channel=body.channel,
        actor=user,
        module="commission",
        action="gate.probe",
        now=now,
    )
    gp.audit(session, module="commission", action="gate.probe")
    session.commit()
    assert gp.commission.id is not None
    return GateCheckResponse(
        allowed=True, commission_id=gp.commission.id, target_id=body.target_id, channel=body.channel
    )
