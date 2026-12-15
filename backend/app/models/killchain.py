from datetime import datetime

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow


class ChainRun(SQLModel, table=True):
    """One EMULATED run of an attack chain against an in-scope target.

    `stages_json` records, per stage, whether it was emulated and which synthetic events it
    appended. There is deliberately no field for tokens, cookies, codes or credentials: an
    emulated run has none to store.
    """

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    chain_id: str = Field(index=True)
    target_id: int = Field(foreign_key="target.id")
    actor_id: int | None = Field(default=None, foreign_key="user.id")
    mode: str = "emulated"
    stages_json: list = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    events_appended: int = 0
    created_at: datetime = Field(default_factory=utcnow)


class SyntheticLogEvent(SQLModel, table=True):
    """The local, offline log store the identity detections run against.

    Every row is a copy of an event from `fixtures/synthetic_signin_events.json` — either the
    benign baseline (negatives) or a synthetic event appended by an emulated chain stage.
    """

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    chain_run_id: int | None = Field(default=None, foreign_key="chainrun.id", index=True)
    stage_order: int | None = None
    log_table: str = Field(index=True)
    time_generated: str = ""
    source: str = "baseline"  # baseline | chain
    fixture_label: str = ""  # positive | negative (from the fixture; never used by evaluators)
    fixture_detection_id: str | None = None
    event_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    created_at: datetime = Field(default_factory=utcnow)


class Drill(SQLModel, table=True):
    """Drill: a SOC triage exercise over one emulated chain run.

    The analyst gets the run's synthetic events mixed with the benign baseline, without labels,
    and marks each malicious or benign. The answer key is the run itself, so it never needs to
    be stored or shown before submission.
    """

    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    chain_run_id: int = Field(foreign_key="chainrun.id", index=True)
    event_ids_json: list = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    started_by: int | None = Field(default=None, foreign_key="user.id")
    created_at: datetime = Field(default_factory=utcnow)
    submitted_at: datetime | None = None
    answers_json: list = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    score_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
