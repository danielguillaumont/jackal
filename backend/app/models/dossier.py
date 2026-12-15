from datetime import datetime

from sqlalchemy import Column
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow
from app.core.crypto import EncryptedString


class DossierItem(SQLModel, table=True):
    """One cited OSINT finding about a target, with a retention deadline."""

    id: int | None = Field(default=None, primary_key=True)
    target_id: int = Field(foreign_key="target.id", index=True)
    source: str
    data_type: str = Field(index=True)
    # Encrypted at rest (AES-256-GCM); application code always sees plaintext.
    value: str = Field(sa_column=Column(EncryptedString, nullable=False))
    confidence: float = Field(ge=0.0, le=1.0)
    citation: str
    collected_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime
