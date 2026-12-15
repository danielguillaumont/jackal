"""Engagement, target, and membership routes (Commission module)."""

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlmodel import Session

from app.core import access
from app.core.db import get_session
from app.core.rbac import get_current_user, lead_only, writer
from app.models.user import User
from app.modules.commission import service
from app.modules.commission.schemas import (
    EngagementCreate,
    EngagementRead,
    TargetCreate,
    TargetRead,
    UserRead,
)

router = APIRouter(tags=["engagements"])


def _user_read(u: User) -> UserRead:
    assert u.id is not None
    return UserRead(id=u.id, email=u.email, display_name=u.display_name, role=u.role)


@router.get("/engagements", response_model=list[EngagementRead])
def list_engagements(
    user: User = Depends(get_current_user), session: Session = Depends(get_session)
) -> list[EngagementRead]:
    # Only engagements the caller is a member of.
    return [
        service.to_engagement_read(e)
        for e in service.list_engagements(session)
        if access.is_member(session, user.id, e.id or -1)
    ]


@router.post("/engagements", response_model=EngagementRead, status_code=201)
def create_engagement(
    body: EngagementCreate, user: User = Depends(writer), session: Session = Depends(get_session)
) -> EngagementRead:
    return service.to_engagement_read(service.create_engagement(session, user, body))


@router.get("/engagements/{engagement_id}", response_model=EngagementRead)
def get_engagement(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> EngagementRead:
    return service.to_engagement_read(service.get_engagement(session, engagement_id))


@router.post("/engagements/{engagement_id}/close", response_model=EngagementRead)
def close_engagement(
    user: User = Depends(lead_only),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> EngagementRead:
    return service.to_engagement_read(service.close_engagement(session, user, engagement_id))


# --- membership ------------------------------------------------------------


class MemberRequest(BaseModel):
    user_id: int


@router.get("/engagements/{engagement_id}/members", response_model=list[UserRead])
def list_members(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> list[UserRead]:
    return [_user_read(u) for u in service.list_members(session, engagement_id)]


@router.post("/engagements/{engagement_id}/members", response_model=list[UserRead], status_code=201)
def add_member(
    body: MemberRequest,
    user: User = Depends(lead_only),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> list[UserRead]:
    service.add_member(session, user, engagement_id, body.user_id)
    return [_user_read(u) for u in service.list_members(session, engagement_id)]


@router.delete("/engagements/{engagement_id}/members/{user_id}", status_code=204)
def remove_member(
    user_id: int,
    user: User = Depends(lead_only),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> None:
    service.remove_member(session, user, engagement_id, user_id)


# --- targets ---------------------------------------------------------------


@router.get("/engagements/{engagement_id}/targets", response_model=list[TargetRead])
def list_targets(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> list[TargetRead]:
    return [service.to_target_read(t) for t in service.list_targets(session, engagement_id)]


@router.post("/engagements/{engagement_id}/targets", response_model=TargetRead, status_code=201)
def add_target(
    body: TargetCreate,
    user: User = Depends(writer),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> TargetRead:
    return service.to_target_read(service.add_target(session, user, engagement_id, body))


@router.get("/targets/{target_id}", response_model=TargetRead)
def get_target(
    target_id: int,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> TargetRead:
    t = service.get_target(session, target_id)
    access.assert_member(session, user, t.engagement_id)
    return service.to_target_read(t)
