"""Remediation tracker routes: findings followed until evidence verifies the fix."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlmodel import Session

from app.core import access
from app.core.clock import get_now
from app.core.db import get_session
from app.core.rbac import any_user, writer
from app.core.schemas import InputDatetime, UTCDatetime
from app.models.remediation import RemediationItem
from app.models.user import User
from app.modules.debrief import remediation

router = APIRouter(tags=["remediation"])


class ItemRead(BaseModel):
    id: int
    engagement_id: int
    finding: str
    severity: str
    status: str
    owner: str
    note: str
    still_raised: bool
    first_raised_at: UTCDatetime
    last_seen_at: UTCDatetime
    verified_at: UTCDatetime | None
    verified_by: str
    accepted_reason: str
    accepted_until: UTCDatetime | None
    updated_at: UTCDatetime


class Tracker(BaseModel):
    open: int
    in_progress: int
    fixed: int
    verified: int
    risk_accepted: int
    items: list[ItemRead]


class SyncResult(BaseModel):
    transitions: list[dict[str, str]]
    tracker: Tracker


class ItemUpdate(BaseModel):
    status: str | None = None
    owner: str | None = None
    note: str | None = None
    accepted_reason: str | None = None
    accepted_until: InputDatetime | None = None


def _read(r: RemediationItem) -> ItemRead:
    assert r.id is not None
    return ItemRead(
        id=r.id,
        engagement_id=r.engagement_id,
        finding=r.key,
        severity=r.severity,
        status=r.status,
        owner=r.owner,
        note=r.note,
        still_raised=r.still_raised,
        first_raised_at=r.first_raised_at,
        last_seen_at=r.last_seen_at,
        verified_at=r.verified_at,
        verified_by=r.verified_by,
        accepted_reason=r.accepted_reason,
        accepted_until=r.accepted_until,
        updated_at=r.updated_at,
    )


def _tracker(session: Session, engagement_id: int) -> Tracker:
    rows = remediation.items(session, engagement_id)
    counts = {s: sum(1 for r in rows if r.status == s) for s in remediation.STATUSES}
    return Tracker(**counts, items=[_read(r) for r in rows])


@router.get("/engagements/{engagement_id}/remediation", response_model=Tracker)
def tracker(
    _: User = Depends(any_user),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> Tracker:
    return _tracker(session, engagement_id)


@router.post("/engagements/{engagement_id}/remediation/sync", response_model=SyncResult)
def sync(
    user: User = Depends(writer),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
    now: datetime = Depends(get_now),
) -> SyncResult:
    """Recompute every finding from the engagement's evidence and move items accordingly."""
    moved = remediation.sync(session, user, engagement_id, now, trigger=f"re-check by {user.email}")
    return SyncResult(
        transitions=[t.__dict__ for t in moved], tracker=_tracker(session, engagement_id)
    )


@router.patch("/remediation/{item_id}", response_model=ItemRead)
def update_item(
    item_id: int,
    body: ItemUpdate,
    user: User = Depends(any_user),
    session: Session = Depends(get_session),
    now: datetime = Depends(get_now),
) -> ItemRead:
    """The team sets owner, notes and open / in progress / fixed. Only the client (a
    client_observer) accepts a risk. Nobody sets verified: evidence does."""
    return _read(
        remediation.update(
            session,
            user,
            item_id,
            status=body.status,
            owner=body.owner,
            note=body.note,
            accepted_reason=body.accepted_reason,
            accepted_until=body.accepted_until,
            now=now,
        )
    )
