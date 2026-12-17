"""Remediation tracking: each debrief finding followed until evidence shows it is fixed."""

from datetime import datetime

from sqlalchemy import UniqueConstraint
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow


class RemediationItem(SQLModel, table=True):
    __table_args__ = (UniqueConstraint("engagement_id", "key"),)

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    # The finding's title: stable across debriefs, unlike its F-number.
    key: str
    severity: str = "medium"
    # open | in_progress | fixed (claimed) | verified (evidence) | risk_accepted (by the client)
    status: str = "open"
    owner: str = ""
    note: str = ""
    still_raised: bool = True
    first_raised_at: datetime = Field(default_factory=utcnow)
    last_seen_at: datetime = Field(default_factory=utcnow)
    verified_at: datetime | None = None
    verified_by: str = ""
    accepted_by: int | None = Field(default=None, foreign_key="user.id")
    accepted_reason: str = ""
    accepted_until: datetime | None = None
    updated_at: datetime = Field(default_factory=utcnow)
    updated_by: int | None = Field(default=None, foreign_key="user.id")
