from datetime import datetime
from enum import StrEnum

from sqlmodel import Field, SQLModel

from app.core.clock import utcnow


class LedgerOutcome(StrEnum):
    """What the blue team saw for one red action (VECTR-style purple-team outcomes)."""

    blocked = "blocked"  # prevented outright
    alerted = "alerted"  # an alert fired and reached an analyst
    logged = "logged"  # telemetry exists, but nothing alerted
    missed = "missed"  # no trace in the SOC's tooling


class LedgerEntry(SQLModel, table=True):
    """Bianca's Ledger: the blue team's recorded outcome for one exercised technique."""

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    technique: str = Field(index=True)  # ATT&CK or ATLAS id
    source: str = ""  # e.g. "campaign #3", "chain-aitm run #2", "mirage run #5"
    outcome: LedgerOutcome
    minutes_to_detect: float | None = None
    notes: str = ""
    recorded_by: int | None = Field(default=None, foreign_key="user.id")
    created_at: datetime = Field(default_factory=utcnow)
