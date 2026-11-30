from datetime import datetime

from sqlalchemy import JSON, Column, Text
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow


class DetectionArtifact(SQLModel, table=True):
    """The blue mirror of one technique a campaign exercises (Bianca).

    Content comes from `fixtures/detection_catalog.json`; `sigma_rule` is the serialized,
    validated YAML for this campaign, or null where the catalog says the technique is not a
    log-based Sigma target.
    """

    id: int | None = Field(default=None, primary_key=True)
    campaign_id: int = Field(foreign_key="campaign.id", index=True)
    mitre_technique: str = Field(index=True)
    technique_name: str = ""
    tactic: str = ""
    detectability: str = ""
    expected_telemetry: list = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    sigma_rule: str | None = Field(default=None, sa_column=Column(Text, nullable=True))
    sigma_note: str | None = None
    awareness_lesson: str = ""
    created_at: datetime = Field(default_factory=utcnow)


class TrainerAttempt(SQLModel, table=True):
    """One scored run of the transcript trainer. Stores only the score, never any media."""

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int | None = Field(default=None, foreign_key="engagement.id", index=True)
    user_id: int | None = Field(default=None, foreign_key="user.id")
    sample_id: str
    hits: int
    false_alarms: int
    score: int
    passed: bool
    created_at: datetime = Field(default_factory=utcnow)
