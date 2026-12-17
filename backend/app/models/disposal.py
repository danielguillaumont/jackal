"""Engagement close-out: per-engagement data keys (for crypto-shredding) and disposal records."""

from datetime import datetime

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow


class EngagementKey(SQLModel, table=True):
    """A random 256-bit key per engagement, stored wrapped under the deployment master key.

    Personal data that has to live in an append-only record (the audit chain) is encrypted with
    this key. Disposal deletes the wrapped key, which leaves the ciphertext unreadable without
    touching a single audit row, so the chain still verifies.
    """

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", unique=True, index=True)
    wrapped_key: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    destroyed_at: datetime | None = None


class Disposal(SQLModel, table=True):
    """The sealed destruction certificate for one engagement's collected data."""

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", unique=True, index=True)
    disposed_by: int | None = Field(default=None, foreign_key="user.id")
    disposed_at: datetime = Field(default_factory=utcnow)
    certificate_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    certificate_sha256: str
