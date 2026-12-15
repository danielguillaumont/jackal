"""Drill — SOC triage over an emulated kill-chain run, scored.

Kept off the /killchain router on purpose: kill-chain routes accept nothing but a target id (the
M8 invariant). A drill replays events already in the local synthetic store and touches no target,
so it is RBAC-gated and audited but not Commission-gated.
"""

from fastapi import APIRouter, Depends
from sqlmodel import Session

from app.core.db import get_session
from app.core.rbac import any_user
from app.models.user import User
from app.modules.commission import service as commission
from app.modules.killchain import drill

router = APIRouter(prefix="/drills", tags=["drill"])


@router.post("/runs/{run_id}", response_model=drill.DrillRead, status_code=201)
def start_drill(
    run_id: int, user: User = Depends(any_user), session: Session = Depends(get_session)
) -> drill.DrillRead:
    return drill.to_read(session, drill.start(session, user, run_id))


@router.get("/engagements/{engagement_id}", response_model=list[drill.DrillRead])
def list_drills(
    engagement_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> list[drill.DrillRead]:
    commission.get_engagement(session, engagement_id)
    return [drill.to_read(session, d) for d in drill.list_for_engagement(session, engagement_id)]


@router.get("/{drill_id}", response_model=drill.DrillRead)
def get_drill(
    drill_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> drill.DrillRead:
    return drill.to_read(session, drill.get(session, drill_id))


@router.post("/{drill_id}/submit", response_model=drill.DrillRead)
def submit_drill(
    drill_id: int,
    body: drill.SubmitRequest,
    user: User = Depends(any_user),
    session: Session = Depends(get_session),
) -> drill.DrillRead:
    return drill.to_read(session, drill.submit(session, user, drill_id, body))
