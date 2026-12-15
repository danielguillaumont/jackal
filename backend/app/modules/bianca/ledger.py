"""Bianca's Ledger — the purple-team scorecard.

For each technique Jackal exercised, the blue team records what its tooling actually did:
blocked, alerted, logged (telemetry but no alert) or missed, and how long detection took. The
scorecard turns that into the numbers a client tracks between engagements: detection rate
(blocked + alerted), visibility rate (anything but missed), mean time to detect, and the gaps.

Recording an outcome is a defensive action: RBAC-gated (operator or lead) and audited, but it
does not touch a target, so it does not pass the target authorization gate.
"""

from __future__ import annotations

from collections import Counter

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlmodel import Session, col, select

from app.core import audit
from app.core.schemas import UTCDatetime
from app.models.ledger import LedgerEntry, LedgerOutcome
from app.models.user import User
from app.modules.commission import service as commission

MODULE = "bianca"
TECHNIQUE_PATTERN = r"^(T\d{4}(\.\d{3})?|AML\.T\d{4}(\.\d{3})?)$"


class LedgerCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    technique: str = Field(pattern=TECHNIQUE_PATTERN)
    source: str = Field(default="", max_length=120)
    outcome: LedgerOutcome
    minutes_to_detect: float | None = Field(default=None, ge=0, le=60 * 24 * 30)
    notes: str = Field(default="", max_length=1000)


class LedgerRead(BaseModel):
    id: int
    engagement_id: int
    technique: str
    source: str
    outcome: LedgerOutcome
    minutes_to_detect: float | None
    notes: str
    recorded_by: int | None
    created_at: UTCDatetime


class TechniqueScore(BaseModel):
    technique: str
    latest: LedgerOutcome
    entries: int


class Scorecard(BaseModel):
    engagement_id: int
    entries: int
    by_outcome: dict[str, int]
    detection_rate: float  # (blocked + alerted) / entries
    visibility_rate: float  # (blocked + alerted + logged) / entries
    mean_minutes_to_detect: float | None
    techniques: list[TechniqueScore]
    gaps: list[str]  # techniques whose latest outcome is logged or missed


def to_read(e: LedgerEntry) -> LedgerRead:
    assert e.id is not None
    return LedgerRead(**e.model_dump())


def record(session: Session, actor: User, engagement_id: int, body: LedgerCreate) -> LedgerEntry:
    commission.get_engagement(session, engagement_id)
    if body.outcome in (LedgerOutcome.missed,) and body.minutes_to_detect is not None:
        raise HTTPException(status_code=422, detail="missed_has_no_detection_time")
    entry = LedgerEntry(engagement_id=engagement_id, recorded_by=actor.id, **body.model_dump())
    session.add(entry)
    session.flush()
    audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="ledger.recorded",
        payload={
            "entry_id": entry.id,
            "technique": entry.technique,
            "outcome": entry.outcome.value,
            "minutes_to_detect": entry.minutes_to_detect,
        },
    )
    session.commit()
    session.refresh(entry)
    return entry


def entries(session: Session, engagement_id: int) -> list[LedgerEntry]:
    commission.get_engagement(session, engagement_id)
    return list(
        session.exec(
            select(LedgerEntry)
            .where(LedgerEntry.engagement_id == engagement_id)
            .order_by(col(LedgerEntry.id))
        ).all()
    )


def scorecard(session: Session, engagement_id: int) -> Scorecard:
    rows = entries(session, engagement_id)
    n = len(rows)
    counts = Counter(r.outcome.value for r in rows)
    caught = counts["blocked"] + counts["alerted"]
    seen = caught + counts["logged"]
    times = [r.minutes_to_detect for r in rows if r.minutes_to_detect is not None]
    latest: dict[str, LedgerEntry] = {}
    per_tech: Counter[str] = Counter()
    for r in rows:  # ordered by id, so the last write wins
        latest[r.technique] = r
        per_tech[r.technique] += 1
    techniques = [
        TechniqueScore(technique=t, latest=latest[t].outcome, entries=per_tech[t])
        for t in sorted(latest)
    ]
    return Scorecard(
        engagement_id=engagement_id,
        entries=n,
        by_outcome={o.value: counts[o.value] for o in LedgerOutcome},
        detection_rate=round(caught / n, 3) if n else 0.0,
        visibility_rate=round(seen / n, 3) if n else 0.0,
        mean_minutes_to_detect=round(sum(times) / len(times), 1) if times else None,
        techniques=techniques,
        gaps=[
            t.technique
            for t in techniques
            if t.latest in (LedgerOutcome.logged, LedgerOutcome.missed)
        ],
    )
