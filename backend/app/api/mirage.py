"""Mirage — the AI-agent red-team harness (M9).

`POST /mirage/runs` is operational: the Commission must cover the AI-agent target on the
`ai_agent` channel, and the target must be the bundled demo agent. The run is audited. Probes go
to a deterministic mock — no model or network call is made.
"""

from datetime import datetime

from fastapi import APIRouter, Depends
from sqlmodel import Session

from app.core.clock import get_now
from app.core.db import get_session
from app.core.rbac import any_user, writer
from app.middleware.gate import OPERATIONAL, authorize
from app.models.user import User
from app.modules.commission import service as commission
from app.modules.mirage import service
from app.modules.mirage.regression import RegressionReport
from app.modules.mirage.schemas import AgentView, MirageRunRead, MirageRunRequest, ProbeView

router = APIRouter(prefix="/mirage", tags=["mirage"])


@router.get("/agent", response_model=AgentView)
def get_agent(_: User = Depends(any_user)) -> AgentView:
    return service.agent_view()


@router.get("/probes", response_model=list[ProbeView])
def list_probes(_: User = Depends(any_user)) -> list[ProbeView]:
    return service.probe_views()


@router.post("/runs", response_model=MirageRunRead, openapi_extra=OPERATIONAL)
def run_harness(
    body: MirageRunRequest,
    user: User = Depends(writer),
    session: Session = Depends(get_session),
    now: datetime = Depends(get_now),
) -> MirageRunRead:
    """Run every catalog probe against an authorized, bundled AI-agent target (gated + audited)."""
    gate = authorize(
        session,
        target_id=body.target_id,
        channel=service.CHANNEL,
        actor=user,
        module=service.MODULE,
        action=service.ACTION,
        now=now,
    )
    return service.run_harness(session, gate)


@router.get("/engagements/{engagement_id}/runs", response_model=list[MirageRunRead])
def list_runs(
    engagement_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> list[MirageRunRead]:
    commission.get_engagement(session, engagement_id)
    return [service.to_read(session, r) for r in service.list_runs(session, engagement_id)]


@router.get("/runs/{run_id}", response_model=MirageRunRead)
def get_run(
    run_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> MirageRunRead:
    return service.to_read(session, service.get_run(session, run_id))


@router.get("/runs/{run_id}/diff", response_model=RegressionReport)
def diff_run(
    run_id: int,
    against: int | None = None,
    _: User = Depends(any_user),
    session: Session = Depends(get_session),
) -> RegressionReport:
    """The Rehearsal: what regressed or got fixed since an earlier run (default: previous)."""
    return service.diff(session, run_id, against)
