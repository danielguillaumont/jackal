from datetime import datetime

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow


class ApiToken(SQLModel, table=True):
    """A scoped, expiring credential for automation (a CI job, a SIEM pull).

    Only a SHA-256 of the secret is stored; the full token is shown once, at creation. A token
    acts as its owner, narrowed to its scopes, optionally to one engagement, and only on the
    routes `app/core/api_tokens.py` allowlists. It can never act on a target.
    """

    id: int | None = Field(default=None, primary_key=True)
    key_id: str = Field(index=True, unique=True)
    secret_sha256: str
    user_id: int = Field(foreign_key="user.id", index=True)
    engagement_id: int | None = Field(default=None, foreign_key="engagement.id")
    name: str
    scopes_json: list = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None
