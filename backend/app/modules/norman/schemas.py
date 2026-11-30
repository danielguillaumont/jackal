from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from app.core.schemas import UTCDatetime
from app.models.campaign import CampaignStatus, SimEventType
from app.models.enums import Channel


class PretextRead(BaseModel):
    id: int
    channel: Channel
    title: str
    body_template: str
    variables: list[str]
    mitre_mapping: list[str]
    awareness_note: str
    builtin: bool


class CampaignCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    channel: Channel
    pretext_id: int
    persona_id: int | None = None
    recipient_target_ids: list[int] = Field(
        default_factory=list, description="In-scope target ids to include as simulation recipients"
    )


class RecipientState(BaseModel):
    recipient_ref: str
    target_id: int | None
    stages: list[SimEventType]


class CampaignRead(BaseModel):
    id: int
    engagement_id: int
    name: str
    channel: Channel
    pretext_id: int | None
    persona_id: int | None
    status: CampaignStatus
    mitre_techniques: list[str]
    recipients: list[RecipientState]
    has_vishing_script: bool
    landing_token: str
    created_at: UTCDatetime
    launched_at: UTCDatetime | None


class PreviewRequest(BaseModel):
    recipient_target_id: int | None = None


class RenderedPretext(BaseModel):
    subject: str
    body: str
    training_url: str
    mitre_mapping: list[str]
    # Proof for the UI and tests that the generated artifact collects nothing.
    collects_credentials: Literal[False] = False


class SimStats(BaseModel):
    recipients: int
    sent: int
    opened: int
    clicked: int
    reported: int
    trained: int
    click_rate: float
    report_rate: float


class AdvanceRequest(BaseModel):
    recipient_ref: str
    event_type: SimEventType


class LaunchResult(BaseModel):
    campaign_id: int
    status: CampaignStatus
    sent: int
    audit_event_id: int


# --- vishing script (practice only; no call placed, no audio generated) ----


class VishingOption(BaseModel):
    label: str
    next: str


class VishingNode(BaseModel):
    speaker: str
    line: str
    coaching: str = ""
    options: list[VishingOption] = Field(default_factory=list)
    terminal: str | None = None


class VishingScript(BaseModel):
    start: str
    nodes: dict[str, VishingNode]


class VishingStepResult(BaseModel):
    node_id: str
    node: VishingNode
    is_terminal: bool


# --- "your own IOCs" (feeds Bianca in M5) ----------------------------------


class Ioc(BaseModel):
    type: str
    value: str
    note: str


class IocPanel(BaseModel):
    campaign_id: int
    techniques: list[str]
    iocs: list[Ioc]
    telemetry_hints: list[str]


class LandingPage(BaseModel):
    """The static training page. It has no form, no inputs, and no submit endpoint."""

    campaign_id: int
    headline: str
    lesson: str
    techniques: list[str]
    has_input_fields: Literal[False] = False
    extra: dict[str, Any] = Field(default_factory=dict)
