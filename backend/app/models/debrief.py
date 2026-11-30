from datetime import datetime

from sqlalchemy import JSON, Column, Text
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow


class DebriefReport(SQLModel, table=True):
    """An immutable snapshot of a generated client report.

    `report_json` is the structured content; `markdown` is the canonical rendering and `sha256`
    its digest, which is also written to the audit chain so a delivered report can be verified.
    The PDF is rendered on demand from `report_json`.
    """

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    generated_by: int | None = Field(default=None, foreign_key="user.id")
    generated_at: datetime = Field(default_factory=utcnow)
    report_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    markdown: str = Field(sa_column=Column(Text, nullable=False))
    sha256: str
