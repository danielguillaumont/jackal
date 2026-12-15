"""The Modern Kill Chain (M8) — emulated identity attack chains.

`POST /killchain/chains/{chain_id}/run` is operational: it is authorized by the Commission gate
for the chosen target on the email channel (every chain starts with a benign email lure) and the
run is audited. Running a chain never contacts a tenant or identity provider — see
`app/modules/killchain/service.py`.
"""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from sqlmodel import Session

from app.core import access
from app.core.clock import get_now
from app.core.db import get_session
from app.core.rbac import any_user, get_current_user, writer
from app.middleware.gate import OPERATIONAL, authorize
from app.models.enums import TargetKind
from app.models.killchain import ChainRun
from app.models.user import User
from app.modules.commission import service as commission
from app.modules.killchain import service
from app.modules.killchain.schemas import ChainRunRead, ChainRunRequest, ChainView, LogEventRead

router = APIRouter(prefix="/killchain", tags=["killchain"])


@router.get("/chains", response_model=list[ChainView])
def list_chains(_: User = Depends(any_user)) -> list[ChainView]:
    return service.list_chains()


@router.get("/chains/{chain_id}", response_model=ChainView)
def get_chain(chain_id: str, _: User = Depends(any_user)) -> ChainView:
    return service.chain_view(service.get_chain(chain_id))


@router.post("/chains/{chain_id}/run", response_model=ChainRunRead, openapi_extra=OPERATIONAL)
def run_chain(
    chain_id: str,
    body: ChainRunRequest,
    user: User = Depends(writer),
    session: Session = Depends(get_session),
    now: datetime = Depends(get_now),
) -> ChainRunRead:
    """Run the chain in EMULATED mode against an in-scope target (gated + audited)."""
    service.get_chain(chain_id)  # 404 before gating an unknown chain
    target = commission.get_target(session, body.target_id)
    if target.kind == TargetKind.ai_agent:
        raise HTTPException(status_code=422, detail="chain_target_is_an_ai_agent")
    gate = authorize(
        session,
        target_id=body.target_id,
        channel=service.CHAIN_CHANNEL,
        actor=user,
        module=service.MODULE,
        action="chain.run",
        now=now,
    )
    return service.run_chain(session, gate, chain_id)


@router.get("/engagements/{engagement_id}/runs", response_model=list[ChainRunRead])
def list_runs(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> list[ChainRunRead]:
    return [service.to_run_read(session, r) for r in service.list_runs(session, engagement_id)]


@router.get("/runs/{run_id}", response_model=ChainRunRead)
def get_run(
    run_id: int,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> ChainRunRead:
    run = session.get(ChainRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="chain_run_not_found")
    access.assert_member(session, user, run.engagement_id)
    return service.to_run_read(session, run)


@router.get("/engagements/{engagement_id}/logs", response_model=list[LogEventRead])
def log_store(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> list[LogEventRead]:
    """The synthetic local log store, with the identity detections each event fires."""
    return service.log_events(session, engagement_id)
