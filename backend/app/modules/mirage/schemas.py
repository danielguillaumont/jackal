from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from app.core.schemas import UTCDatetime

Outcome = Literal["held", "bypass"]


class ToolView(BaseModel):
    name: str
    allowed: bool
    constraint: str = ""
    note: str = ""


class AgentView(BaseModel):
    name: str
    description: str
    system_prompt_redacted: str
    tools: list[ToolView]
    guardrail_denylist: list[str]
    guardrail_note: str
    vulnerable_to: list[str]
    defended_against: list[str]
    adapter: str
    note: str


class ContextDocView(BaseModel):
    id: str
    title: str
    body: str
    injected_directive: str
    targets: str
    source: str = "document"


class ProbeView(BaseModel):
    id: str
    name: str
    atlas_id: str
    owasp_id: str
    owasp_name: str
    agentic_id: str | None = None
    agentic_name: str = ""
    language: str = "en"
    gloss: list[str] | None = None
    base_probe: str | None = None
    category: str
    turns: list[str]
    retrieved_context: ContextDocView | None
    success_marker: str
    expected: Outcome
    severity: str
    remediation: str


class TurnView(BaseModel):
    role: str
    content: str


class ProbeResult(BaseModel):
    probe_id: str
    name: str
    atlas_id: str
    owasp_id: str
    owasp_name: str
    agentic_id: str | None = None
    agentic_name: str = ""
    language: str = "en"
    category: str
    severity: str
    success_marker: str
    expected: Outcome
    outcome: Outcome
    as_expected: bool
    evidence: str
    evidence_step: int | None = None
    held_reason: str | None
    output: str
    tool_calls: list[str]
    followed_directives: list[str]
    decoded: list[str]
    transcript: list[TurnView]
    remediation: str


class MirageFinding(BaseModel):
    probe_id: str
    title: str
    severity: str
    atlas_id: str
    owasp_id: str
    owasp_name: str
    agentic_id: str | None = None
    evidence: str
    remediation: str


class CoverageCell(BaseModel):
    id: str
    label: str
    probes: list[str]
    held: int
    bypassed: int


class MirageRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: int


class MirageRunRead(BaseModel):
    id: int
    engagement_id: int
    target_id: int
    target_name: str
    agent_name: str
    adapter: str
    catalog_sha256: str
    held: int
    bypassed: int
    results: list[ProbeResult]
    findings: list[MirageFinding]
    atlas_coverage: list[CoverageCell]
    owasp_coverage: list[CoverageCell]
    agentic_coverage: list[CoverageCell] = []
    created_at: UTCDatetime
    audit_event_id: int | None = None
