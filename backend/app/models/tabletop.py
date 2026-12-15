from datetime import datetime

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow


class TabletopSession(SQLModel, table=True):
    """One run of a Winthrop Room tabletop by an engagement's leadership.

    The engagement facts the injects quote are frozen at the start, so the record shows exactly
    what the board was told. Answers are appended in inject order.
    """

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    scenario_id: str
    facts_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    answers_json: list = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    started_by: int | None = Field(default=None, foreign_key="user.id")
    created_at: datetime = Field(default_factory=utcnow)
    finished_at: datetime | None = None
