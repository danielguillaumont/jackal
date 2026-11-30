from datetime import datetime

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow


class AuditEvent(SQLModel, table=True):
    """Append-only, hash-chained record of an operational action (CLAUDE.md §6).

    `payload_json` is kept alongside `payload_hash` so the log is readable; verification
    recomputes both the payload hash and the chain hash.
    """

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    actor_id: int | None = Field(default=None, foreign_key="user.id")
    module: str
    action: str
    payload_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    payload_hash: str
    prev_hash: str
    hash: str = Field(index=True)
    created_at: datetime = Field(default_factory=utcnow)
