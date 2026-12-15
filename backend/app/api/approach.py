"""The Approach — recon / OSINT routes."""

from datetime import datetime

from fastapi import APIRouter, Depends
from sqlmodel import Session

from app.connectors import get_osint_connector
from app.connectors.base import OsintConnector
from app.core import access
from app.core.clock import get_now
from app.core.db import get_session
from app.core.rbac import get_current_user, writer
from app.middleware.gate import OPERATIONAL, GatePass, gated
from app.models.enums import Channel
from app.models.user import User
from app.modules.approach import service
from app.modules.approach.schemas import (
    AttackSurfaceRead,
    CollectionResult,
    DossierRead,
    SweepResult,
    TargetSurfaceSummary,
)
from app.modules.commission import service as commission

router = APIRouter(tags=["approach"])


@router.post(
    "/targets/{target_id}/collect", response_model=CollectionResult, openapi_extra=OPERATIONAL
)
def collect(
    gate: GatePass = Depends(gated(Channel.osint, module="approach", action="osint.collect")),
    connector: OsintConnector = Depends(get_osint_connector),
    session: Session = Depends(get_session),
) -> CollectionResult:
    """Collect passive OSINT for a target. Requires a commission covering the `osint` channel."""
    return service.collect(session, gate, connector)


@router.get("/targets/{target_id}/dossier", response_model=DossierRead)
def get_dossier(
    target_id: int,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> DossierRead:
    access.assert_member(session, user, commission.get_target(session, target_id).engagement_id)
    return service.dossier(session, target_id)


@router.get("/targets/{target_id}/attack-surface", response_model=AttackSurfaceRead)
def get_attack_surface(
    target_id: int,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> AttackSurfaceRead:
    """Exposed services and surface notes from the (synthetic) Nmap enrichment, by host."""
    access.assert_member(session, user, commission.get_target(session, target_id).engagement_id)
    return service.attack_surface(session, target_id)


@router.get("/engagements/{engagement_id}/dossier", response_model=list[TargetSurfaceSummary])
def engagement_dossier(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> list[TargetSurfaceSummary]:
    return service.engagement_summary(session, engagement_id)


@router.post("/engagements/{engagement_id}/dossier/sweep", response_model=SweepResult)
def sweep(
    user: User = Depends(writer),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
    now: datetime = Depends(get_now),
) -> SweepResult:
    """Retention sweep: purge expired findings. Reduces data held, so it is not gated."""
    return service.retention_sweep(session, user, engagement_id, now)
