from __future__ import annotations

from typing import Literal

from pydantic import BaseModel

from app.core.schemas import UTCDatetime
from app.modules.bianca.schemas import CoverageRead

Severity = Literal["high", "medium", "low", "positive"]


class EngagementInfo(BaseModel):
    id: int
    name: str
    client_name: str
    status: str


class CommissionSummary(BaseModel):
    id: int
    status: str
    signed_by: str | None
    signature_hash: str | None
    valid_from: UTCDatetime
    valid_to: UTCDatetime
    channels: list[str]
    targets_in_scope: int
    kill_switch_engaged: bool
    summary: str
    objectives: list[str]
    exclusions: list[str]


class FunnelMetrics(BaseModel):
    recipients: int
    sent: int
    opened: int
    clicked: int
    reported: int
    trained: int
    open_rate: float
    click_rate: float
    report_rate: float
    median_minutes_to_report: float | None
    minutes_to_first_report: float | None
    median_minutes_to_click: float | None


class CampaignMetrics(FunnelMetrics):
    campaign_id: int
    name: str
    channel: str
    status: str
    launched_at: UTCDatetime | None
    techniques: list[str]


class DepartmentMetrics(BaseModel):
    department: str
    recipients: int
    clicked: int
    reported: int
    click_rate: float
    report_rate: float


class EngagementMetrics(FunnelMetrics):
    campaigns_launched: int
    trainer_attempts: int
    trainer_pass_rate: float | None


class ExposureRow(BaseModel):
    target_name: str
    items: int
    score: int


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    detail: str
    evidence: list[str]
    techniques: list[str] = []


class Remediation(BaseModel):
    priority: int
    action: str
    rationale: str
    owner: str
    addresses: list[str]


class Integrity(BaseModel):
    audit_events: int
    chain_valid: bool
    first_break_id: int | None
    chain_head: str | None
    gate_refusals: int
    refusals_by_reason: dict[str, int]


class DebriefContent(BaseModel):
    engagement: EngagementInfo
    generated_at: UTCDatetime
    generated_by: str | None
    commission: CommissionSummary | None
    executive_summary: list[str]
    metrics: EngagementMetrics
    campaigns: list[CampaignMetrics]
    departments: list[DepartmentMetrics]
    findings: list[Finding]
    remediation: list[Remediation]
    coverage: CoverageRead
    exposure: list[ExposureRow]
    integrity: Integrity
    safety_statement: list[str]


class DebriefSummary(BaseModel):
    id: int
    engagement_id: int
    generated_at: UTCDatetime
    generated_by: str | None
    sha256: str
    findings: int


class DebriefRead(DebriefSummary):
    report: DebriefContent
    markdown: str
