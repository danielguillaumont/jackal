"""Engagement and target routes (Commission module)."""

from fastapi import APIRouter, Depends
from sqlmodel import Session

from app.core.db import get_session
from app.core.rbac import any_user, lead_only, writer
from app.models.user import User
from app.modules.commission import service
from app.modules.commission.schemas import (
    EngagementCreate,
    EngagementRead,
    TargetCreate,
    TargetRead,
)

router = APIRouter(tags=["engagements"])


@router.get("/engagements", response_model=list[EngagementRead])
def list_engagements(
    _: User = Depends(any_user), session: Session = Depends(get_session)
) -> list[EngagementRead]:
    return [service.to_engagement_read(e) for e in service.list_engagements(session)]


@router.post("/engagements", response_model=EngagementRead, status_code=201)
def create_engagement(
    body: EngagementCreate, user: User = Depends(writer), session: Session = Depends(get_session)
) -> EngagementRead:
    return service.to_engagement_read(service.create_engagement(session, user, body))


@router.get("/engagements/{engagement_id}", response_model=EngagementRead)
def get_engagement(
    engagement_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> EngagementRead:
    return service.to_engagement_read(service.get_engagement(session, engagement_id))


@router.post("/engagements/{engagement_id}/close", response_model=EngagementRead)
def close_engagement(
    engagement_id: int, user: User = Depends(lead_only), session: Session = Depends(get_session)
) -> EngagementRead:
    return service.to_engagement_read(service.close_engagement(session, user, engagement_id))


@router.get("/engagements/{engagement_id}/targets", response_model=list[TargetRead])
def list_targets(
    engagement_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> list[TargetRead]:
    return [service.to_target_read(t) for t in service.list_targets(session, engagement_id)]


@router.post("/engagements/{engagement_id}/targets", response_model=TargetRead, status_code=201)
def add_target(
    engagement_id: int,
    body: TargetCreate,
    user: User = Depends(writer),
    session: Session = Depends(get_session),
) -> TargetRead:
    return service.to_target_read(service.add_target(session, user, engagement_id, body))


@router.get("/targets/{target_id}", response_model=TargetRead)
def get_target(
    target_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> TargetRead:
    return service.to_target_read(service.get_target(session, target_id))
