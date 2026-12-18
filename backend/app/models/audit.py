from datetime import datetime

from sqlalchemy import JSON, Column, Index
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow


class AuditEvent(SQLModel, table=True):
    """Append-only, hash-chained record of an operational action (CLAUDE.md §6).

    `payload_json` is kept alongside `payload_hash` so the log is readable; verification
    recomputes both the payload hash and the chain hash.

    Each event's `prev_hash` is unique within its engagement: two writers that read the same chain
    tip can't both append after it, so the chain can never fork. The second writer's transaction
    fails instead of silently branching the log.
    """

    __table_args__ = (
        Index("ux_auditevent_engagement_prev", "engagement_id", "prev_hash", unique=True),
    )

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


class AuditCheckpoint(SQLModel, table=True):
    """An Ed25519-sealed anchor of an engagement's audit-chain tip (THREAT_MODEL §4 Tampering).

    The hash chain is tamper-*evident* only to someone who cannot recompute it; an attacker with
    database write access can rewrite every event and re-hash the chain so `verify_chain` passes.
    A checkpoint seals the chain tip (its hash, count, and the last event id) with a key the server
    holds and clients pin out of band, so a wholesale rewrite can no longer produce a checkpoint
    that verifies against Jackal's public key. Append-only, like the events it anchors.
    """

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    through_event_id: int | None = None  # last AuditEvent.id covered (None if the chain is empty)
    event_count: int = 0  # number of events covered
    tip_hash: str  # hash of the tip event, or the genesis constant for an empty chain
    prev_checkpoint_sig: str  # signature of the previous checkpoint, chaining the checkpoints
    sealed_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    created_at: datetime = Field(default_factory=utcnow)
