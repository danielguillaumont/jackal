"""Per-engagement entitlement (SECURITY_REVIEW §2).

Roles (operator|lead) are global, which meant any authenticated operator could read and mutate
*every* engagement's data — a systemic IDOR for a tool that holds OSINT on people. Membership is
the entitlement layer: access to an engagement's resources, and operations against its targets,
require the caller to be a member. The creator is enrolled on creation; a lead manages the rest.

Leads are NOT given a global bypass on purpose — otherwise the IDOR would simply move up a role.
A lead who needs another engagement adds themselves (or is added) as a member, which is auditable.
"""

from __future__ import annotations

from fastapi import Depends, HTTPException, status
from sqlmodel import Session, select

from app.core.db import get_session
from app.core.rbac import get_current_user
from app.models.engagement import Engagement
from app.models.membership import EngagementMembership
from app.models.user import User


def is_member(session: Session, user_id: int | None, engagement_id: int) -> bool:
    if user_id is None:
        return False
    return (
        session.exec(
            select(EngagementMembership).where(
                EngagementMembership.engagement_id == engagement_id,
                EngagementMembership.user_id == user_id,
            )
        ).first()
        is not None
    )


def assert_member(session: Session, user: User, engagement_id: int) -> None:
    """Raise 403 unless the user is a member of the engagement."""
    if not is_member(session, user.id, engagement_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"reason": "not_a_member", "engagement_id": engagement_id},
        )


def require_engagement_access(
    engagement_id: int,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> int:
    """Dependency for `/engagements/{engagement_id}/...` routes: authenticate, then require
    membership. 404 if the engagement doesn't exist, 403 if the caller isn't a member."""
    if session.get(Engagement, engagement_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="engagement_not_found")
    assert_member(session, user, engagement_id)
    return engagement_id
