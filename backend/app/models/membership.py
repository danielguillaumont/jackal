from datetime import datetime

from sqlmodel import Field, SQLModel, UniqueConstraint

from app.core.clock import utcnow


class EngagementMembership(SQLModel, table=True):
    """Who may access an engagement (SECURITY_REVIEW §2). Access to an engagement's data —
    dossiers, personas, runs, reports — and to operations against its targets is restricted to
    its members. The engagement's creator is enrolled automatically; a lead adds or removes others.
    Roles stay global (operator|lead); membership is the per-engagement entitlement layer on top.
    """

    __table_args__ = (UniqueConstraint("engagement_id", "user_id", name="uq_membership"),)

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    user_id: int = Field(foreign_key="user.id", index=True)
    created_at: datetime = Field(default_factory=utcnow)
