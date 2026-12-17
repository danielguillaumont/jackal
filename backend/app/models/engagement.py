from datetime import datetime

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow
from app.models.enums import CommissionStatus, EngagementStatus, TargetKind


class Engagement(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    name: str
    client_name: str
    status: EngagementStatus = Field(default=EngagementStatus.active)
    created_at: datetime = Field(default_factory=utcnow)
    closed_at: datetime | None = None
    # Legal hold: a lead can stop scheduled disposal while a dispute or investigation runs.
    legal_hold: bool = False
    legal_hold_reason: str = ""


class Commission(SQLModel, table=True):
    """The signed authorization. Nothing operational runs unless one covers the action."""

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    scope_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    roe_text: str = ""
    allowlist_json: list = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    channels_json: list = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    valid_from: datetime
    valid_to: datetime
    drafted_by: int | None = Field(default=None, foreign_key="user.id")
    signed_by: int | None = Field(default=None, foreign_key="user.id")
    signed_at: datetime | None = None
    signature_hash: str | None = None
    kill_switch_engaged: bool = False
    status: CommissionStatus = Field(default=CommissionStatus.draft)
    created_at: datetime = Field(default_factory=utcnow)


class Target(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    kind: TargetKind = Field(default=TargetKind.person)
    name: str
    org: str = ""
    attributes_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
