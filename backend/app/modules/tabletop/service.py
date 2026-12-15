"""The Winthrop Room — a board tabletop exercise built from the engagement's own results.

Leadership plays through a short incident, one inject at a time. Each inject quotes what this
engagement measured (click rate, identity stages caught, AI probes bypassed, Ledger detection
rate, resilience score), so the board rehearses against its own organisation, not a generic one.
Every option carries a 0-2 score and the consequence that follows from it.

The facts are frozen when the session starts. Starting and finishing are audited. A tabletop
touches no target, so it is RBAC-gated but not Commission-gated.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlmodel import Session, col, select

from app.core import audit
from app.core.clock import utcnow
from app.core.config import get_settings
from app.core.schemas import UTCDatetime
from app.models.tabletop import TabletopSession
from app.models.user import User
from app.modules.commission import service as commission
from app.modules.debrief import builder

SCHEMA = "jackal.tabletop.v1"
MODULE = "tabletop"
FACT_KEYS = (
    "click_rate",
    "first_report",
    "identity_line",
    "ai_line",
    "detection_line",
    "resilience",
)


class Option(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    text: str
    score: int = Field(ge=0, le=2)
    consequence: str


class Inject(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    clock: str
    narrative: str
    question: str
    options: list[Option] = Field(min_length=2)

    @model_validator(mode="after")
    def _one_best_answer(self) -> Inject:
        if not any(o.score == 2 for o in self.options):
            raise ValueError(f"{self.id}: needs at least one option scored 2")
        if len({o.id for o in self.options}) != len(self.options):
            raise ValueError(f"{self.id}: duplicate option id")
        return self


class Scenario(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    summary: str
    injects: list[Inject] = Field(min_length=1)

    @property
    def max_score(self) -> int:
        return 2 * len(self.injects)


class ScenarioFile(BaseModel):
    schema_: str = Field(alias="schema")
    note: str = ""
    scenarios: list[Scenario]


class InjectView(BaseModel):
    id: str
    clock: str
    narrative: str
    question: str
    options: list[dict[str, str]]  # id + text only: scores stay hidden until answered


class AnswerView(BaseModel):
    inject_id: str
    option_id: str
    text: str
    score: int
    best: str  # the text of a 2-point option
    consequence: str


class SessionRead(BaseModel):
    id: int
    engagement_id: int
    scenario_id: str
    title: str
    created_at: UTCDatetime
    finished_at: UTCDatetime | None
    answers: list[AnswerView]
    next: InjectView | None
    score: int
    max_score: int


class AnswerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    inject_id: str
    option_id: str


# --- scenarios -------------------------------------------------------------------------


def _dir() -> Path:
    return get_settings().fixtures_dir / "tabletop"


@lru_cache(maxsize=2)
def _load(directory: str, fingerprint: str) -> dict[str, Scenario]:
    """Load every scenario file in the tabletop directory (one scenario pack per file)."""
    loaded: dict[str, Scenario] = {}
    for path in sorted(Path(directory).glob("*.json")):
        raw = json.loads(path.read_text("utf-8"))
        if raw.get("schema") != SCHEMA:
            raise ValueError(f"{path.name}: expected schema {SCHEMA!r}")
        for s in ScenarioFile.model_validate(raw).scenarios:
            if s.id in loaded:
                raise ValueError(f"duplicate tabletop scenario id {s.id!r}")
            for i in s.injects:
                for text in (i.narrative, i.question):
                    _render(text, dict.fromkeys(FACT_KEYS, ""))  # unknown placeholders fail here
            loaded[s.id] = s
    if not loaded:
        raise ValueError(f"no tabletop scenarios found in {directory}")
    return loaded


def scenarios() -> dict[str, Scenario]:
    d = _dir()
    fingerprint = ";".join(f"{p.name}:{p.stat().st_mtime}" for p in sorted(d.glob("*.json")))
    return _load(str(d), fingerprint)


def get_scenario(scenario_id: str) -> Scenario:
    s = scenarios().get(scenario_id)
    if s is None:
        raise HTTPException(status_code=404, detail="scenario_not_found")
    return s


def _render(text: str, facts: dict[str, str]) -> str:
    try:
        return text.format(**facts)
    except KeyError as exc:
        raise ValueError(f"unknown placeholder {exc} in tabletop text") from exc


# --- the engagement's facts ------------------------------------------------------------


def engagement_facts(session: Session, engagement_id: int) -> dict[str, str]:
    r = builder.build(session, engagement_id, utcnow(), None)
    m = r.metrics
    stages = [s for c in r.chains for s in c.emulated_stages]
    caught = sum(bool(s.caught_by) for s in stages)
    first = m.minutes_to_first_report
    return {
        "click_rate": f"{round(m.click_rate * 100)}%" if m.sent else "none (no lure was sent)",
        "first_report": f"{round(first)} minutes" if first is not None else "never",
        "identity_line": (
            f"In this engagement, detections caught {caught} of {len(stages)} emulated identity "
            "attack stages."
            if stages
            else "No identity attack chain was exercised in this engagement."
        ),
        "ai_line": (
            f"In this engagement, {r.ai_harness.bypassed} of "
            f"{r.ai_harness.held + r.ai_harness.bypassed} prompt-injection probes got past the "
            "assistant's guardrails."
            if r.ai_harness
            else "The assistant was not tested in this engagement."
        ),
        "detection_line": (
            f"The blue team's Ledger shows {round(r.purple_scorecard.detection_rate * 100)}% of "
            "techniques blocked or alerted."
            if r.purple_scorecard
            else "No defensive outcomes were recorded in the Ledger."
        ),
        "resilience": (
            f"{r.resilience.score}/100 ({r.resilience.grade})"
            if r.resilience and r.resilience.score is not None
            else "not measured"
        ),
    }


# --- sessions ---------------------------------------------------------------------------


def _inject_view(i: Inject, facts: dict[str, str]) -> InjectView:
    return InjectView(
        id=i.id,
        clock=i.clock,
        narrative=_render(i.narrative, facts),
        question=_render(i.question, facts),
        options=[{"id": o.id, "text": o.text} for o in i.options],
    )


def to_read(t: TabletopSession) -> SessionRead:
    assert t.id is not None
    sc = get_scenario(t.scenario_id)
    by_id = {i.id: i for i in sc.injects}
    answers = []
    for a in t.answers_json:
        inject = by_id[a["inject_id"]]
        opt = next(o for o in inject.options if o.id == a["option_id"])
        best = next(o for o in inject.options if o.score == 2)
        answers.append(
            AnswerView(
                inject_id=inject.id,
                option_id=opt.id,
                text=opt.text,
                score=opt.score,
                best=best.text,
                consequence=opt.consequence,
            )
        )
    pending = sc.injects[len(answers)] if len(answers) < len(sc.injects) else None
    return SessionRead(
        id=t.id,
        engagement_id=t.engagement_id,
        scenario_id=sc.id,
        title=sc.title,
        created_at=t.created_at,
        finished_at=t.finished_at,
        answers=answers,
        next=_inject_view(pending, t.facts_json) if pending else None,
        score=sum(a.score for a in answers),
        max_score=sc.max_score,
    )


def start(session: Session, actor: User, engagement_id: int, scenario_id: str) -> TabletopSession:
    commission.get_engagement(session, engagement_id)
    get_scenario(scenario_id)
    t = TabletopSession(
        engagement_id=engagement_id,
        scenario_id=scenario_id,
        facts_json=engagement_facts(session, engagement_id),
        started_by=actor.id,
    )
    session.add(t)
    session.flush()
    audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="tabletop.started",
        payload={"session_id": t.id, "scenario_id": scenario_id},
    )
    session.commit()
    session.refresh(t)
    return t


def get(session: Session, session_id: int) -> TabletopSession:
    t = session.get(TabletopSession, session_id)
    if t is None:
        raise HTTPException(status_code=404, detail="tabletop_session_not_found")
    return t


def answer(session: Session, actor: User, session_id: int, body: AnswerRequest) -> TabletopSession:
    t = get(session, session_id)
    sc = get_scenario(t.scenario_id)
    done = len(t.answers_json)
    if done >= len(sc.injects):
        raise HTTPException(status_code=409, detail="tabletop_finished")
    expected = sc.injects[done]
    if body.inject_id != expected.id:
        raise HTTPException(status_code=409, detail="not_the_current_inject")
    if body.option_id not in {o.id for o in expected.options}:
        raise HTTPException(status_code=422, detail="unknown_option")
    t.answers_json = [
        *t.answers_json,
        {"inject_id": body.inject_id, "option_id": body.option_id, "by": actor.id},
    ]
    if len(t.answers_json) == len(sc.injects):
        t.finished_at = utcnow()
        read = to_read(t)
        audit.record(
            session,
            engagement_id=t.engagement_id,
            actor_id=actor.id,
            module=MODULE,
            action="tabletop.finished",
            payload={"session_id": t.id, "score": read.score, "max_score": read.max_score},
        )
    session.add(t)
    session.commit()
    session.refresh(t)
    return t


def list_for_engagement(session: Session, engagement_id: int) -> list[TabletopSession]:
    commission.get_engagement(session, engagement_id)
    return list(
        session.exec(
            select(TabletopSession)
            .where(TabletopSession.engagement_id == engagement_id)
            .order_by(col(TabletopSession.id).desc())
        ).all()
    )
