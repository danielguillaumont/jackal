from __future__ import annotations

from typing import Literal

from pydantic import BaseModel

from app.core.schemas import UTCDatetime
from app.modules.bianca.ledger import Scorecard
from app.modules.bianca.schemas import CoverageRead
from app.modules.debrief.resilience import Resilience

Severity = Literal["high", "medium", "low", "positive"]
Audience = Literal["technical", "executive", "legal"]
AUDIENCES: tuple[Audience, ...] = ("technical", "executive", "legal")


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
    roe_text: str = ""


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
    # Remediation status from the tracker, when the finding is tracked.
    status: str | None = None
    status_note: str | None = None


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


class ChainStageOutcome(BaseModel):
    order: int
    name: str
    attack_id: str
    emulated: bool
    executed: bool
    detections: list[str]  # detection ids the stage cites
    unresolved: list[str]  # cited ids missing from identity_detections.json
    caught_by: list[str]


class ChainRunSummary(BaseModel):
    run_id: int
    chain_id: str
    chain_name: str
    target_name: str
    created_at: UTCDatetime
    mode: str
    events_appended: int
    stages: list[ChainStageOutcome]

    @property
    def emulated_stages(self) -> list[ChainStageOutcome]:
        return [s for s in self.stages if s.emulated and s.executed]


class IdentityDetectionSummary(BaseModel):
    id: str
    name: str
    entra_risks: list[str]
    kql: str
    has_sigma: bool
    fired_events: int
    evaluated: bool = True  # false: production query only (no offline telemetry to run it on)


class AiProbeOutcome(BaseModel):
    probe_id: str
    name: str
    atlas_id: str
    owasp_id: str
    owasp_name: str
    severity: str
    outcome: str  # held | bypass
    evidence: str
    remediation: str


class AiHarnessSummary(BaseModel):
    """The latest Mirage run against the bundled demo agent (M9)."""

    run_id: int
    target_name: str
    agent_name: str
    adapter: str
    catalog_sha256: str
    created_at: UTCDatetime
    held: int
    bypassed: int
    probes: list[AiProbeOutcome]


class ProofDetection(BaseModel):
    id: str
    name: str
    attack_ids: list[str]
    readiness: str
    missing: list[str] = []
    fired_rows: int = 0


class TelemetryProof(BaseModel):
    """The latest Test Fire on the client's own exported logs (not a baseline run)."""

    run_id: int
    label: str
    created_at: UTCDatetime
    input_sha256: str
    events: int
    span_start: UTCDatetime | None
    span_end: UTCDatetime | None
    ready: int
    degraded: int
    blind: int
    detections: list[ProofDetection]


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
    # M8 — absent from snapshots generated before the kill-chain module existed.
    chains: list[ChainRunSummary] = []
    identity_detections: list[IdentityDetectionSummary] = []
    ai_harness: AiHarnessSummary | None = None
    # Bianca's Ledger — absent from snapshots generated before the ledger existed.
    purple_scorecard: Scorecard | None = None
    resilience: Resilience | None = None
    # The Test Fire — absent from snapshots generated before it existed.
    telemetry_proof: TelemetryProof | None = None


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
    variants: dict[str, str] = {}  # audience -> SHA-256 of that variant's Markdown
