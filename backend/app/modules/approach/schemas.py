from __future__ import annotations

from pydantic import BaseModel

from app.core.schemas import UTCDatetime


class DossierItemRead(BaseModel):
    id: int
    target_id: int
    source: str
    data_type: str
    category: str
    value: str
    confidence: float
    citation: str
    collected_at: UTCDatetime
    expires_at: UTCDatetime


class CategoryScoreRead(BaseModel):
    category: str
    weight: float
    exposure: float
    findings: int


class SurfaceScoreRead(BaseModel):
    score: int
    categories: list[CategoryScoreRead]


class DossierRead(BaseModel):
    target_id: int
    target_name: str
    items: list[DossierItemRead]
    surface: SurfaceScoreRead


class CollectionResult(BaseModel):
    target_id: int
    connector: str
    items_added: int
    items_refreshed: int
    audit_event_id: int
    dossier: DossierRead


class TargetSurfaceSummary(BaseModel):
    target_id: int
    target_name: str
    items: int
    score: int
    next_expiry: UTCDatetime | None


class SweepResult(BaseModel):
    purged: int
    audit_event_id: int


class SurfacePort(BaseModel):
    port: int
    service: str
    state: str
    note: str


class SurfaceHost(BaseModel):
    ip: str
    hostname: str
    ports: list[SurfacePort]


class SurfaceNote(BaseModel):
    text: str
    detections: list[str]  # Bianca detection ids the note links to


class AttackSurfaceRead(BaseModel):
    """Exposed services and surface notes collected for a target (M9 Nmap enrichment)."""

    target_id: int
    target_name: str
    source: str
    hosts: list[SurfaceHost]
    notes: list[SurfaceNote]
    collected_at: UTCDatetime | None
