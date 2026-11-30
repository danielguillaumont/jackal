from __future__ import annotations

from pydantic import BaseModel

from app.core.schemas import UTCDatetime


class SniperSubject(BaseModel):
    target_id: int
    name: str
    org: str
    title: str
    department: str
    fictional_basis: list[str]  # contact points on reserved documentation domains


class TimelineEntry(BaseModel):
    at: UTCDatetime
    kind: str  # osint | campaign | chain | refusal
    title: str
    detail: str


class Hook(BaseModel):
    category: str
    data_type: str
    value: str
    confidence: float
    citation: str


class PlanStep(BaseModel):
    order: int
    channel: str
    authorized: bool
    refusal_reason: str | None
    contact_point: bool
    pretext_id: int | None
    pretext_title: str
    mitre: list[str]
    rationale: list[str]
    awareness_note: str
    safety: str


class SniperPlan(BaseModel):
    subject: SniperSubject
    timeline: list[TimelineEntry]
    hooks: list[Hook]
    steps: list[PlanStep]
    summary: str
    assist_backend: str
    model_called: bool
    plan_sha256: str
    generated_at: UTCDatetime
    audit_event_id: int | None = None
    note: str = (
        "Benign simulation plan for one fictional, commissioned subject. Every link resolves to a "
        "static training page; voice is a practice script only. Launch still goes through Norman "
        "and the gate."
    )
