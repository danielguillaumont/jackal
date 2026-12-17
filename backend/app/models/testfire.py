from datetime import datetime

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow


class TestFireRun(SQLModel, table=True):
    """The kept summary of one Test Fire: Jackal's detections run on a client's real logs.

    Data minimisation is the point of this table's shape. The raw logs are processed in memory
    and never stored; only their SHA-256 and size, the time span they cover, and per-detection
    counts are kept. User names and IP addresses from the evidence go back to the caller in the
    report and are not persisted.
    """

    __test__ = False

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    actor_id: int | None = Field(default=None, foreign_key="user.id")
    label: str = ""
    input_sha256: str
    input_bytes: int
    events: int
    span_start: datetime | None = None
    span_end: datetime | None = None
    baseline: bool = False
    formats_json: list = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    summary_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    results_json: list = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    tuning_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    created_at: datetime = Field(default_factory=utcnow)
