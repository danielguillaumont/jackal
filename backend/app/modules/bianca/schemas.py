from __future__ import annotations

from pydantic import BaseModel, Field

from app.core.schemas import UTCDatetime
from app.modules.bianca.trainer import QuizOption, TranscriptLine
from app.modules.bianca.translate import Translations


class DetectionArtifactRead(BaseModel):
    id: int
    campaign_id: int
    mitre_technique: str
    technique_name: str
    tactic: str
    detectability: str
    expected_telemetry: list[str]
    sigma_rule: str | None
    sigma_note: str | None
    awareness_lesson: str
    created_at: UTCDatetime
    # The Translator: the Sigma rule as KQL, SPL and an Elastic query string.
    translations: Translations | None = None


class GenerationResult(BaseModel):
    campaign_id: int
    generated: int
    with_sigma: int
    unmapped: list[str]
    artifacts: list[DetectionArtifactRead]


class RedAction(BaseModel):
    channel: str
    pretext_title: str
    persona_name: str | None
    recipients: int
    sent: int
    clicked: int
    reported: int


class MirrorRow(BaseModel):
    technique: str
    name: str
    tactic: str
    red: RedAction
    blue: DetectionArtifactRead | None


class MirrorRead(BaseModel):
    campaign_id: int
    campaign_name: str
    status: str
    rows: list[MirrorRow]


class CoverageCell(BaseModel):
    technique: str
    name: str
    tactic: str
    jackal_module: str
    detectability: str
    exercised: int
    detection_ready: bool
    has_sigma: bool


class CoverageRead(BaseModel):
    engagement_id: int
    tactics: list[str]
    cells: list[CoverageCell]
    exercised_techniques: int
    total_techniques: int


# --- trainer ---------------------------------------------------------------


class TrainerSampleSummary(BaseModel):
    id: str
    title: str
    channel: str
    attack_id: str
    difficulty: str
    cues_total: int
    min_cues_to_pass: int


class TrainerQuiz(BaseModel):
    id: str
    title: str
    attack_id: str
    difficulty: str
    transcript: list[TranscriptLine]
    options: list[QuizOption]
    min_cues_to_pass: int
    note: str


class TrainerAnswer(BaseModel):
    selected: list[str] = Field(default_factory=list, description="option_ids the user flags")
    engagement_id: int | None = None


class TrainerStats(BaseModel):
    attempts: int
    passed: int
    pass_rate: float
    mean_score: float
