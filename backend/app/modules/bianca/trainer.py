"""Transcript-based vishing / deepfake-call detection trainer (CLAUDE.md §2.2).

Detection + training ONLY. It presents fictional, annotated call transcripts from
`fixtures/vishing_samples/transcripts.json`, quizzes the user on the annotated `detection_cues`,
and scores against each sample's `min_cues_to_pass`. It never generates, clones, or synthesizes
any voice or likeness, and it serves no audio: there is no media code path in this module.
"""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from app.core.config import get_settings

TRAINER_SCHEMA = "jackal.vishing_trainer.v1"


class TranscriptLine(BaseModel):
    speaker: str
    line: str


class DetectionCue(BaseModel):
    marker: str
    tell: str


class SampleScoring(BaseModel):
    min_cues_to_pass: int


class TrainerSample(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    title: str
    channel: str
    attack_id: str
    difficulty: str
    transcript: list[TranscriptLine]
    detection_cues: list[DetectionCue]
    correct_action: str
    scoring: SampleScoring


class TrainerSet(BaseModel):
    schema_: str
    note: str = ""
    samples: list[TrainerSample]

    def by_id(self) -> dict[str, TrainerSample]:
        return {s.id: s for s in self.samples}


class TrainerError(ValueError):
    pass


def samples_dir() -> Path:
    return get_settings().fixtures_dir / "vishing_samples"


@lru_cache(maxsize=4)
def _load(path: str, mtime: float) -> TrainerSet:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if raw.get("schema") != TRAINER_SCHEMA:
        raise TrainerError(f"expected schema {TRAINER_SCHEMA!r}, got {raw.get('schema')!r}")
    ts = TrainerSet(schema_=raw["schema"], note=raw.get("note", ""), samples=raw["samples"])
    for s in ts.samples:
        if not 0 < s.scoring.min_cues_to_pass <= len(s.detection_cues):
            raise TrainerError(
                f"{s.id}: min_cues_to_pass must be within 1..{len(s.detection_cues)}"
            )
    return ts


def load_samples(path: Path | None = None) -> TrainerSet:
    p = path or samples_dir() / "transcripts.json"
    if not p.exists():
        raise TrainerError(f"trainer transcripts not found at {p}")
    return _load(str(p), p.stat().st_mtime)


# --- quiz ------------------------------------------------------------------


class QuizOption(BaseModel):
    option_id: str
    marker: str


def _opt_id(sample_id: str, index: int) -> str:
    return f"{sample_id}:{index}"


def quiz_options(ts: TrainerSet, sample_id: str) -> list[QuizOption]:
    """This sample's cue markers, mixed with other samples' markers as distractors.

    The order is deterministic per sample so a quiz is reproducible. Tells are not revealed.
    """
    sample = ts.by_id()[sample_id]
    options = [
        QuizOption(option_id=_opt_id(sample.id, i), marker=c.marker)
        for i, c in enumerate(sample.detection_cues)
    ]
    for other in ts.samples:
        if other.id == sample.id:
            continue
        options += [
            QuizOption(option_id=_opt_id(other.id, i), marker=c.marker)
            for i, c in enumerate(other.detection_cues)
        ]

    def key(o: QuizOption) -> str:
        return hashlib.sha256(f"{sample_id}|{o.option_id}".encode()).hexdigest()

    return sorted(options, key=key)


class CueFeedback(BaseModel):
    option_id: str
    marker: str
    tell: str
    selected: bool


class QuizResult(BaseModel):
    sample_id: str
    hits: int
    false_alarms: int
    missed: int
    score: int
    min_cues_to_pass: int
    passed: bool
    cues: list[CueFeedback]
    distractors_selected: list[str]
    correct_action: str


def score(ts: TrainerSet, sample_id: str, selected: list[str]) -> QuizResult:
    """hits = real cues selected; false alarms = distractors selected.

    score = max(0, hits − false_alarms); pass when score ≥ min_cues_to_pass.
    """
    sample = ts.by_id()[sample_id]
    chosen = set(selected)
    real = {_opt_id(sample.id, i): c for i, c in enumerate(sample.detection_cues)}
    valid = {o.option_id: o.marker for o in quiz_options(ts, sample_id)}
    unknown = chosen - set(valid)
    if unknown:
        raise TrainerError(f"unknown option ids: {sorted(unknown)}")

    hits = len(chosen & set(real))
    false = sorted(chosen - set(real))
    total = max(0, hits - len(false))
    need = sample.scoring.min_cues_to_pass
    return QuizResult(
        sample_id=sample_id,
        hits=hits,
        false_alarms=len(false),
        missed=len(real) - hits,
        score=total,
        min_cues_to_pass=need,
        passed=total >= need,
        cues=[
            CueFeedback(option_id=oid, marker=c.marker, tell=c.tell, selected=oid in chosen)
            for oid, c in real.items()
        ],
        distractors_selected=[valid[f] for f in false],
        correct_action=sample.correct_action,
    )
