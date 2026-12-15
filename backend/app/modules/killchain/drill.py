"""Drill — a SOC triage exercise replayed from one emulated chain run.

The analyst sees an alert queue: the run's synthetic events mixed with the engagement's benign
baseline, in time order, with every label that would give the answer away removed. They mark each
event malicious or benign and may name the ATT&CK technique. Scoring compares that with the run:
which events it appended, at which stage, for which technique.

Starting and submitting a drill are audited. A drill touches no target and replays only events
already in the local synthetic store, so it is RBAC-gated but not Commission-gated.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlmodel import Session, col, select

from app.core import audit
from app.core.clock import utcnow
from app.core.schemas import UTCDatetime
from app.models.killchain import ChainRun, Drill, SyntheticLogEvent
from app.models.user import User

MODULE = "killchain"
TECHNIQUE_RE = r"^T\d{4}(\.\d{3})?$"
# Weights of the 0-100 drill score.
W_RECALL, W_PRECISION, W_TECHNIQUE = 50, 30, 20


class QueueEvent(BaseModel):
    id: int
    log_table: str
    time_generated: str
    event: dict[str, Any]


class Answer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: int
    verdict: Literal["malicious", "benign"]
    technique: str | None = Field(default=None, pattern=TECHNIQUE_RE)


class SubmitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    answers: list[Answer] = Field(max_length=500)


class StageScore(BaseModel):
    order: int
    name: str
    attack_id: str
    events: int
    caught: bool
    technique_named: bool


class DrillScore(BaseModel):
    true_positives: int
    false_positives: int
    missed: int
    true_negatives: int
    precision: float
    recall: float
    technique_accuracy: float  # of the true positives, how many named the stage's technique
    score: int  # 0-100
    first_caught_stage: int | None
    stages: list[StageScore]
    minutes_taken: float


class DrillRead(BaseModel):
    id: int
    engagement_id: int
    chain_run_id: int
    chain_id: str
    created_at: UTCDatetime
    submitted_at: UTCDatetime | None
    queue: list[QueueEvent]
    result: DrillScore | None


def _run(session: Session, run_id: int) -> ChainRun:
    run = session.get(ChainRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="chain_run_not_found")
    return run


def get(session: Session, drill_id: int) -> Drill:
    d = session.get(Drill, drill_id)
    if d is None:
        raise HTTPException(status_code=404, detail="drill_not_found")
    return d


def _queue_rows(session: Session, d: Drill) -> list[SyntheticLogEvent]:
    rows = session.exec(
        select(SyntheticLogEvent).where(col(SyntheticLogEvent.id).in_(d.event_ids_json))
    ).all()
    return sorted(rows, key=lambda r: (r.time_generated, r.id or 0))


def to_read(session: Session, d: Drill) -> DrillRead:
    assert d.id is not None
    run = _run(session, d.chain_run_id)
    return DrillRead(
        id=d.id,
        engagement_id=d.engagement_id,
        chain_run_id=d.chain_run_id,
        chain_id=run.chain_id,
        created_at=d.created_at,
        submitted_at=d.submitted_at,
        queue=[
            QueueEvent(
                id=r.id or 0,
                log_table=r.log_table,
                time_generated=r.time_generated,
                event=dict(r.event_json),
            )
            for r in _queue_rows(session, d)
        ],
        result=DrillScore.model_validate(d.score_json) if d.score_json else None,
    )


def start(session: Session, actor: User, run_id: int) -> Drill:
    run = _run(session, run_id)
    malicious = [e for s in run.stages_json for e in s.get("events", [])]
    if not malicious:
        raise HTTPException(status_code=409, detail="run_has_no_synthetic_events")
    baseline = session.exec(
        select(SyntheticLogEvent.id).where(
            SyntheticLogEvent.engagement_id == run.engagement_id,
            SyntheticLogEvent.source == "baseline",
        )
    ).all()
    d = Drill(
        engagement_id=run.engagement_id,
        chain_run_id=run_id,
        event_ids_json=sorted({*malicious, *(i for i in baseline if i is not None)}),
        started_by=actor.id,
    )
    session.add(d)
    session.flush()
    audit.record(
        session,
        engagement_id=run.engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="drill.started",
        payload={"drill_id": d.id, "chain_run_id": run_id, "queue": len(d.event_ids_json)},
    )
    session.commit()
    session.refresh(d)
    return d


def _same_technique(named: str | None, expected: str) -> bool:
    """A sub-technique and its parent count as the same answer: the analyst found the behaviour."""
    return named is not None and named.split(".")[0] == expected.split(".")[0]


def score(run: ChainRun, queue: list[int], answers: list[Answer], started: datetime) -> DrillScore:
    stage_of = {e: s for s in run.stages_json for e in s.get("events", [])}
    marked = {a.event_id: a for a in answers if a.verdict == "malicious"}
    tp = [e for e in marked if e in stage_of]
    fp = [e for e in marked if e not in stage_of]
    missed = [e for e in stage_of if e not in marked]
    tn = len(queue) - len(tp) - len(fp) - len(missed)
    named = [e for e in tp if _same_technique(marked[e].technique, stage_of[e]["attack_id"])]

    stages = []
    for s in run.stages_json:
        events = s.get("events", [])
        if not events:
            continue
        stages.append(
            StageScore(
                order=s["order"],
                name=s["name"],
                attack_id=s["attack_id"],
                events=len(events),
                caught=any(e in marked for e in events),
                technique_named=any(e in named for e in events),
            )
        )
    precision = len(tp) / (len(tp) + len(fp)) if marked else 0.0
    recall = len(tp) / len(stage_of)
    tech = len(named) / len(tp) if tp else 0.0
    caught = [s.order for s in stages if s.caught]
    return DrillScore(
        true_positives=len(tp),
        false_positives=len(fp),
        missed=len(missed),
        true_negatives=tn,
        precision=round(precision, 3),
        recall=round(recall, 3),
        technique_accuracy=round(tech, 3),
        score=round(W_RECALL * recall + W_PRECISION * precision + W_TECHNIQUE * tech),
        first_caught_stage=min(caught) if caught else None,
        stages=stages,
        minutes_taken=round((utcnow() - started).total_seconds() / 60, 1),
    )


def submit(session: Session, actor: User, drill_id: int, body: SubmitRequest) -> Drill:
    d = get(session, drill_id)
    if d.submitted_at is not None:
        raise HTTPException(status_code=409, detail="drill_already_submitted")
    queue = set(d.event_ids_json)
    ids = [a.event_id for a in body.answers]
    if len(ids) != len(set(ids)):
        raise HTTPException(status_code=422, detail="duplicate_event_answer")
    if not set(ids) <= queue:
        raise HTTPException(status_code=422, detail="event_not_in_drill")
    result = score(_run(session, d.chain_run_id), list(queue), body.answers, d.created_at)
    d.answers_json = [a.model_dump() for a in body.answers]
    d.score_json = result.model_dump()
    d.submitted_at = utcnow()
    session.add(d)
    audit.record(
        session,
        engagement_id=d.engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="drill.submitted",
        payload={
            "drill_id": d.id,
            "score": result.score,
            "recall": result.recall,
            "precision": result.precision,
        },
    )
    session.commit()
    session.refresh(d)
    return d


def list_for_engagement(session: Session, engagement_id: int) -> list[Drill]:
    return list(
        session.exec(
            select(Drill).where(Drill.engagement_id == engagement_id).order_by(col(Drill.id).desc())
        ).all()
    )
