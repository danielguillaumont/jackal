from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from app.core.schemas import UTCDatetime
from app.modules.bianca.translate import Translations


class DetectionView(BaseModel):
    id: str
    resolved: bool  # false when a chain cites an id missing from identity_detections.json
    name: str = ""
    summary: str = ""
    data_source: str = ""
    entra_id_protection_risk: list[str] = []
    kql: str = ""
    sigma_yaml: str | None = None
    sigma_note: str | None = None
    response: str = ""
    local_evaluator: bool = False
    translations: Translations | None = None  # Sigma as KQL / SPL / Elastic


class StageView(BaseModel):
    order: int
    name: str
    attack_id: str
    module: str
    emulated: bool
    action: str
    detections: list[DetectionView]


class ChainView(BaseModel):
    id: str
    name: str
    description: str
    stages: list[StageView]


class ChainRunRequest(BaseModel):
    target_id: int


class StageResult(BaseModel):
    order: int
    name: str
    attack_id: str
    emulated: bool
    executed: bool
    note: str
    events: list[int]  # SyntheticLogEvent ids appended by this stage
    caught_by: list[str] = []  # cited detections that fired on this run's synthetic events


class ChainRunRead(BaseModel):
    id: int
    engagement_id: int
    chain_id: str
    chain_name: str
    target_id: int
    target_name: str
    mode: str
    events_appended: int
    stages: list[StageResult]
    created_at: UTCDatetime
    audit_event_id: int | None = None


class LogEventRead(BaseModel):
    id: int
    log_table: str
    time_generated: str
    source: str
    chain_run_id: int | None
    stage_order: int | None
    event: dict[str, Any]
    fired: list[str]


class DetectionResult(BaseModel):
    detection: DetectionView
    fired_event_ids: list[int]
    evaluated: bool


class IdentityPanel(BaseModel):
    engagement_id: int
    events: int
    detections: list[DetectionResult]
