"""Where an engagement's audit chain is streamed: a client SIEM's HTTPS webhook."""

from datetime import datetime

from sqlalchemy import Column
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow
from app.core.crypto import EncryptedString


class AuditSink(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    name: str
    url: str
    format: str = "json"  # json | cef
    # HMAC key the receiver uses to check each delivery. Encrypted at rest; shown once.
    secret: str = Field(sa_column=Column(EncryptedString, nullable=False))
    enabled: bool = True
    created_by: int | None = Field(default=None, foreign_key="user.id")
    created_at: datetime = Field(default_factory=utcnow)
    # Delivery is ordered and at-least-once: everything after `cursor` (an audit event id) is
    # pending. The cursor only moves on a 2xx from the receiver.
    cursor: int = 0
    delivered: int = 0
    failures: int = 0
    last_error: str = ""
    last_delivery_at: datetime | None = None
    next_attempt_at: datetime | None = None
