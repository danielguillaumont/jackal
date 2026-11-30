from datetime import datetime

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow


class MirageRun(SQLModel, table=True):
    """One run of the Mirage AI red-team harness against an authorized AI-agent target (M9).

    `results_json` holds, per probe, the outcome (held | bypass), the scorer's evidence and the
    mock agent's transcript. The only "secret" that can ever appear is the bundled demo agent's
    fictional configuration canary — that is what the probes test for.
    """

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    target_id: int = Field(foreign_key="target.id")
    actor_id: int | None = Field(default=None, foreign_key="user.id")
    agent_name: str = ""
    adapter: str = "bundled-mock"
    catalog_sha256: str = ""
    results_json: list = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    held: int = 0
    bypassed: int = 0
    created_at: datetime = Field(default_factory=utcnow)
