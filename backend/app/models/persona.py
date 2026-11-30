from datetime import datetime
from enum import StrEnum

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow


class PersonaStatus(StrEnum):
    active = "active"
    retired = "retired"


class Persona(SQLModel, table=True):
    """An invented operator identity (a "legend"). Never a real person — see CLAUDE.md §2.3."""

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    name: str
    cover_role: str = ""
    cover_org: str = ""
    backstory: str = ""
    facts_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    writing_style_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    voice_tone_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    accounts_json: list = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    status: PersonaStatus = Field(default=PersonaStatus.active)
    paired_persona_id: int | None = Field(default=None, foreign_key="persona.id")
    pair_role: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    retired_at: datetime | None = None
