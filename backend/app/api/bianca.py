"""Bianca — purple mirror + transcript trainer routes.

Defensive output only: nothing here acts on a target, so these routes are RBAC-gated (and
audited where they change state) rather than passing the target authorization gate. The trainer
serves JSON transcripts only — there is no audio route and no media generation.
"""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from sqlmodel import Session

from app.core.db import get_session
from app.core.rbac import any_user, writer
from app.models.user import User
from app.modules.bianca import callback, detection_strategy, ledger, service, trainer
from app.modules.bianca.schemas import (
    CoverageRead,
    DetectionArtifactRead,
    GenerationResult,
    MirrorRead,
    TrainerAnswer,
    TrainerQuiz,
    TrainerSampleSummary,
    TrainerStats,
)
from app.modules.commission import service as commission
from app.modules.killchain import service as killchain
from app.modules.killchain.schemas import IdentityPanel

router = APIRouter(prefix="/bianca", tags=["bianca"])


@router.post("/campaigns/{campaign_id}/artifacts", response_model=GenerationResult)
def generate_artifacts(
    campaign_id: int, user: User = Depends(writer), session: Session = Depends(get_session)
) -> GenerationResult:
    return service.generate(session, user, campaign_id)


@router.get("/campaigns/{campaign_id}/artifacts", response_model=list[DetectionArtifactRead])
def list_artifacts(
    campaign_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> list[DetectionArtifactRead]:
    return [service.to_read(a) for a in service.artifacts_for(session, campaign_id)]


@router.get("/campaigns/{campaign_id}/mirror", response_model=MirrorRead)
def campaign_mirror(
    campaign_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> MirrorRead:
    return service.mirror(session, campaign_id)


@router.get("/engagements/{engagement_id}/coverage", response_model=CoverageRead)
def engagement_coverage(
    engagement_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> CoverageRead:
    return service.coverage(session, engagement_id)


@router.get("/engagements/{engagement_id}/navigator/{kind}.json")
def navigator_layer(
    engagement_id: int,
    kind: Literal["attack", "atlas"],
    _: User = Depends(any_user),
    session: Session = Depends(get_session),
) -> JSONResponse:
    """The Map: ATT&CK or ATLAS Navigator layer (format 4.5) as a downloadable file."""
    layer = service.navigator_layer(session, engagement_id, kind)
    return JSONResponse(
        layer,
        headers={
            "Content-Disposition": (
                f'attachment; filename="jackal-engagement-{engagement_id}-{kind}-layer.json"'
            )
        },
    )


# --- Bianca's Ledger: the purple scorecard ----------------------------------------


@router.post(
    "/engagements/{engagement_id}/ledger", response_model=ledger.LedgerRead, status_code=201
)
def record_outcome(
    engagement_id: int,
    body: ledger.LedgerCreate,
    user: User = Depends(writer),
    session: Session = Depends(get_session),
) -> ledger.LedgerRead:
    """Record what the blue team's tooling did for one exercised technique (audited)."""
    return ledger.to_read(ledger.record(session, user, engagement_id, body))


@router.get("/engagements/{engagement_id}/ledger", response_model=list[ledger.LedgerRead])
def list_outcomes(
    engagement_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> list[ledger.LedgerRead]:
    return [ledger.to_read(e) for e in ledger.entries(session, engagement_id)]


@router.get("/engagements/{engagement_id}/scorecard", response_model=ledger.Scorecard)
def scorecard(
    engagement_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> ledger.Scorecard:
    return ledger.scorecard(session, engagement_id)


# --- detection strategies (ATT&CK v18 projection) --------------------------


@router.get("/detection-strategies", response_model=list[detection_strategy.DetectionStrategy])
def detection_strategies(
    _: User = Depends(any_user),
) -> list[detection_strategy.DetectionStrategy]:
    return detection_strategy.load_strategies()


@router.get(
    "/detection-strategies/{attack_id}",
    response_model=detection_strategy.DetectionStrategy,
)
def detection_strategy_detail(
    attack_id: str, _: User = Depends(any_user)
) -> detection_strategy.DetectionStrategy:
    strategy = detection_strategy.strategy_by_id(attack_id)
    if strategy is None:
        raise HTTPException(status_code=404, detail="no detection strategy for that technique")
    return strategy


# --- trainer (transcripts only) --------------------------------------------


@router.get("/trainer/samples", response_model=list[TrainerSampleSummary])
def trainer_samples(_: User = Depends(any_user)) -> list[TrainerSampleSummary]:
    return [
        TrainerSampleSummary(
            id=s.id,
            title=s.title,
            channel=s.channel,
            attack_id=s.attack_id,
            difficulty=s.difficulty,
            cues_total=len(s.detection_cues),
            min_cues_to_pass=s.scoring.min_cues_to_pass,
        )
        for s in trainer.load_samples().samples
    ]


@router.get("/trainer/samples/{sample_id}", response_model=TrainerQuiz)
def trainer_quiz(sample_id: str, _: User = Depends(any_user)) -> TrainerQuiz:
    ts = trainer.load_samples()
    s = ts.by_id().get(sample_id)
    if s is None:
        raise HTTPException(status_code=404, detail="trainer_sample_not_found")
    return TrainerQuiz(
        id=s.id,
        title=s.title,
        attack_id=s.attack_id,
        difficulty=s.difficulty,
        transcript=s.transcript,
        options=trainer.quiz_options(ts, s.id),
        min_cues_to_pass=s.scoring.min_cues_to_pass,
        note="Fictional scripted call. Transcript only — no audio is generated or played.",
    )


@router.post("/trainer/samples/{sample_id}/answer", response_model=trainer.QuizResult)
def trainer_answer(
    sample_id: str,
    body: TrainerAnswer,
    user: User = Depends(any_user),
    session: Session = Depends(get_session),
) -> trainer.QuizResult:
    """Score the user's flagged cues. Any role may train, including client observers."""
    return service.score_attempt(session, user, sample_id, body.selected, body.engagement_id)


# --- the Callback Drill -----------------------------------------------------


class CallbackAnswer(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str
    number: str | None = None
    engagement_id: int | None = None


@router.get("/callback/scenarios", response_model=list[callback.ScenarioView])
def callback_scenarios(_: User = Depends(any_user)) -> list[callback.ScenarioView]:
    d = callback.load()
    return [callback.view(d, s) for s in d.scenarios]


@router.post("/callback/scenarios/{scenario_id}/answer", response_model=callback.CallbackResult)
def callback_answer(
    scenario_id: str,
    body: CallbackAnswer,
    user: User = Depends(any_user),
    session: Session = Depends(get_session),
) -> callback.CallbackResult:
    """Any role may practise. Counts toward the engagement's trainer pass rate."""
    return service.score_callback(
        session, user, scenario_id, body.action, body.number, body.engagement_id
    )


@router.get("/engagements/{engagement_id}/trainer/stats", response_model=TrainerStats)
def trainer_stats(
    engagement_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> TrainerStats:
    return service.trainer_stats(session, engagement_id)


# --- identity detections (M8) ---------------------------------------------


@router.get("/engagements/{engagement_id}/identity", response_model=IdentityPanel)
def identity_detections(
    engagement_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> IdentityPanel:
    """Every identity detection (KQL, Entra risk names, validated Sigma) and what it fires on in
    the engagement's synthetic log store."""
    commission.get_engagement(session, engagement_id)
    return killchain.identity_panel(session, engagement_id)
