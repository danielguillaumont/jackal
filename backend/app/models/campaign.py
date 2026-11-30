from datetime import datetime
from enum import StrEnum

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.core.clock import utcnow
from app.models.enums import Channel


class CampaignStatus(StrEnum):
    draft = "draft"
    active = "active"
    completed = "completed"


class SimEventType(StrEnum):
    sent = "sent"
    opened = "opened"
    clicked = "clicked"
    reported = "reported"
    trained = "trained"


class PretextTemplate(SQLModel, table=True):
    """A reusable message pattern mapped to ATT&CK. Templates are benign by construction:

    the body never asks for a secret, and the "click" always resolves to a static training page.
    """

    id: int | None = Field(default=None, primary_key=True)
    channel: Channel
    title: str
    body_template: str
    variables_json: list = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    mitre_mapping_json: list = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    awareness_note: str = ""
    # Voice templates carry a branching practice script (no call placed, no audio produced).
    vishing_script_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    builtin: bool = False


class Campaign(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    name: str
    channel: Channel
    pretext_id: int | None = Field(default=None, foreign_key="pretexttemplate.id")
    persona_id: int | None = Field(default=None, foreign_key="persona.id")
    status: CampaignStatus = Field(default=CampaignStatus.draft)
    mitre_techniques_json: list = Field(
        default_factory=list, sa_column=Column(JSON, nullable=False)
    )
    recipients_json: list = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    vishing_script_json: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    landing_token: str = ""
    created_at: datetime = Field(default_factory=utcnow)
    launched_at: datetime | None = None


class SimEvent(SQLModel, table=True):
    """A benign engagement event. The only recorded facts are which stage a recipient reached.

    No submitted data is ever stored — there is nothing to submit (CLAUDE.md §2.1).
    """

    id: int | None = Field(default=None, primary_key=True)
    campaign_id: int = Field(foreign_key="campaign.id", index=True)
    recipient_ref: str
    event_type: SimEventType
    created_at: datetime = Field(default_factory=utcnow)
