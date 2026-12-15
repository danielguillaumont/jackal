"""Bianca — the purple mirror.

For every technique a campaign exercises, produce its blue-team mirror from the maintainer's
detection catalog: expected telemetry, a Sigma rule serialized to validated YAML (with
engagement placeholders filled), and the awareness lesson. Also: the engagement's ATT&CK
coverage heatmap, the red/blue split view, and the transcript trainer's scoring + stats.
"""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException
from sqlmodel import Session, col, select

from app.core import audit
from app.models.audit import AuditEvent
from app.models.campaign import Campaign, CampaignStatus
from app.models.detection import DetectionArtifact, TrainerAttempt
from app.models.engagement import Target
from app.models.enums import TargetKind
from app.models.killchain import ChainRun
from app.models.persona import Persona
from app.models.user import User
from app.modules.bianca import callback, identity, navigator, sigma, trainer, translate
from app.modules.bianca.attack_reference import ATTACK_REFERENCE
from app.modules.bianca.catalog import load_catalog
from app.modules.bianca.schemas import (
    CoverageCell,
    CoverageRead,
    DetectionArtifactRead,
    GenerationResult,
    MirrorRead,
    MirrorRow,
    RedAction,
    TrainerStats,
)
from app.modules.commission import service as commission
from app.modules.killchain.chains import ChainStage, load_chains
from app.modules.mirage import service as mirage
from app.modules.norman import service as norman

MODULE = "bianca"
LAUNCHED = (CampaignStatus.active, CampaignStatus.completed)


def to_read(a: DetectionArtifact) -> DetectionArtifactRead:
    assert a.id is not None
    return DetectionArtifactRead(
        id=a.id,
        campaign_id=a.campaign_id,
        mitre_technique=a.mitre_technique,
        technique_name=a.technique_name,
        tactic=a.tactic,
        detectability=a.detectability,
        expected_telemetry=a.expected_telemetry,
        sigma_rule=a.sigma_rule,
        sigma_note=a.sigma_note,
        awareness_lesson=a.awareness_lesson,
        created_at=a.created_at,
        translations=translate.from_yaml(a.sigma_rule),
    )


def artifacts_for(session: Session, campaign_id: int) -> list[DetectionArtifact]:
    return list(
        session.exec(
            select(DetectionArtifact)
            .where(DetectionArtifact.campaign_id == campaign_id)
            .order_by(col(DetectionArtifact.id))
        ).all()
    )


def placeholder_context(session: Session, c: Campaign) -> dict[str, Any]:
    """Values for the catalog's {{placeholders}}, drawn from the (fictional) engagement."""
    targets = commission.list_targets(session, c.engagement_id)
    domains = sorted(
        {str(t.attributes_json["domain"]) for t in targets if t.attributes_json.get("domain")}
    )
    return {
        "landing_path": norman.training_url(c).removeprefix("/api"),
        "vip_names": [t.name for t in targets if t.kind == TargetKind.person],
        "org_domains": domains,
    }


def generate(session: Session, actor: User, campaign_id: int) -> GenerationResult:
    """(Re)generate the campaign's detection artifacts from the catalog. Audited."""
    c = norman.get_campaign(session, campaign_id)
    assert c.id is not None
    catalog = load_catalog().by_id()
    for old in artifacts_for(session, c.id):
        session.delete(old)
    session.flush()

    context = placeholder_context(session, c)
    unmapped: list[str] = []
    made: list[DetectionArtifact] = []
    for tid in c.mitre_techniques_json:
        entry = catalog.get(tid)
        if entry is None:
            unmapped.append(tid)
            continue
        rule = (
            sigma.render(entry.sigma_rule, attack_id=tid, scope=c.id, context=context)
            if entry.sigma_rule is not None
            else None
        )
        a = DetectionArtifact(
            campaign_id=c.id,
            mitre_technique=tid,
            technique_name=entry.name,
            tactic=entry.tactic,
            detectability=entry.detectability,
            expected_telemetry=list(entry.expected_telemetry),
            sigma_rule=rule,
            sigma_note=entry.sigma_note,
            awareness_lesson=entry.awareness_lesson,
        )
        session.add(a)
        made.append(a)
    session.flush()
    audit.record(
        session,
        engagement_id=c.engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="detection.generated",
        payload={
            "campaign_id": c.id,
            "techniques": [a.mitre_technique for a in made],
            "with_sigma": sum(1 for a in made if a.sigma_rule),
            "unmapped": unmapped,
        },
    )
    session.commit()
    for a in made:
        session.refresh(a)
    return GenerationResult(
        campaign_id=c.id,
        generated=len(made),
        with_sigma=sum(1 for a in made if a.sigma_rule),
        unmapped=unmapped,
        artifacts=[to_read(a) for a in made],
    )


def mirror(session: Session, campaign_id: int) -> MirrorRead:
    """The split view: each red technique beside its blue artifact (if generated)."""
    c = norman.get_campaign(session, campaign_id)
    assert c.id is not None
    catalog = load_catalog().by_id()
    stats = norman.stats(session, c.id)
    pretext = norman.get_pretext(session, c.pretext_id) if c.pretext_id else None
    persona = session.get(Persona, c.persona_id) if c.persona_id else None
    red = RedAction(
        channel=c.channel.value,
        pretext_title=pretext.title if pretext else "",
        persona_name=persona.name if persona else None,
        recipients=stats.recipients,
        sent=stats.sent,
        clicked=stats.clicked,
        reported=stats.reported,
    )
    blue = {a.mitre_technique: a for a in artifacts_for(session, c.id)}
    rows = []
    for tid in c.mitre_techniques_json:
        entry = catalog.get(tid)
        rows.append(
            MirrorRow(
                technique=tid,
                name=entry.name if entry else tid,
                tactic=entry.tactic if entry else "unknown",
                red=red,
                blue=to_read(blue[tid]) if tid in blue else None,
            )
        )
    return MirrorRead(campaign_id=c.id, campaign_name=c.name, status=c.status.value, rows=rows)


def coverage(session: Session, engagement_id: int) -> CoverageRead:
    """ATT&CK heatmap for the engagement.

    `exercised` counts, per technique: launched campaigns mapping to it, plus OSINT collections
    for Approach techniques, plus personas built for Legend techniques. `detection_ready` means a
    detection artifact exists for it in this engagement.
    """
    commission.get_engagement(session, engagement_id)
    catalog = load_catalog()
    campaigns = norman.list_campaigns(session, engagement_id)
    launched = [c for c in campaigns if c.status in LAUNCHED]
    osint_runs = len(
        session.exec(
            select(AuditEvent).where(
                AuditEvent.engagement_id == engagement_id, AuditEvent.action == "osint.collect"
            )
        ).all()
    )
    personas = len(
        session.exec(select(Persona).where(Persona.engagement_id == engagement_id)).all()
    )
    ready: set[str] = set()
    for c in campaigns:
        assert c.id is not None
        ready |= {a.mitre_technique for a in artifacts_for(session, c.id)}

    cells = []
    for t in catalog.techniques:
        n = sum(1 for c in launched if t.attack_id in c.mitre_techniques_json)
        if t.jackal_module == "approach":
            n += osint_runs
        if t.jackal_module == "legend":
            n += personas
        cells.append(
            CoverageCell(
                technique=t.attack_id,
                name=t.name,
                tactic=t.tactic,
                jackal_module=t.jackal_module,
                detectability=t.detectability,
                exercised=n,
                detection_ready=t.attack_id in ready,
                has_sigma=t.sigma_rule is not None,
            )
        )
    cells += _chain_cells(session, engagement_id, {c.technique for c in cells})
    tactics = list(dict.fromkeys(c.tactic for c in cells))
    return CoverageRead(
        engagement_id=engagement_id,
        tactics=tactics,
        cells=cells,
        exercised_techniques=sum(1 for c in cells if c.exercised),
        total_techniques=len(cells),
    )


def _chain_cells(session: Session, engagement_id: int, known: set[str]) -> list[CoverageCell]:
    """Heatmap cells for M8 chain techniques not already in the detection catalog.

    `exercised` counts emulated runs of a stage with that technique; `detection_ready` means
    the stage cites at least one identity detection that exists in the fixture.
    """
    detections = identity.load_detections().by_id()
    runs = session.exec(select(ChainRun).where(ChainRun.engagement_id == engagement_id)).all()
    by_tech: dict[str, list[ChainStage]] = {}
    for chain in load_chains().chains:
        for st in chain.stages:
            if st.attack_id not in known:
                by_tech.setdefault(st.attack_id, []).append(st)
    cells = []
    for tid, stages in by_tech.items():
        name, tactic = ATTACK_REFERENCE.get(tid, (stages[0].name, "unknown"))
        cited = {d for st in stages for d in st.detection_ids if d in detections}
        exercised = sum(
            1
            for r in runs
            for st in r.stages_json
            if st.get("attack_id") == tid and st.get("executed")
        )
        cells.append(
            CoverageCell(
                technique=tid,
                name=name,
                tactic=tactic,
                jackal_module="killchain",
                detectability="emulated",
                exercised=exercised,
                detection_ready=bool(cited),
                has_sigma=any(detections[d].sigma_rule is not None for d in cited),
            )
        )
    return cells


# --- trainer ---------------------------------------------------------------


def score_attempt(
    session: Session, actor: User, sample_id: str, selected: list[str], engagement_id: int | None
) -> trainer.QuizResult:
    ts = trainer.load_samples()
    if sample_id not in ts.by_id():
        raise HTTPException(status_code=404, detail="trainer_sample_not_found")
    try:
        result = trainer.score(ts, sample_id, selected)
    except trainer.TrainerError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if engagement_id is not None:
        commission.get_engagement(session, engagement_id)
    session.add(
        TrainerAttempt(
            engagement_id=engagement_id,
            user_id=actor.id,
            sample_id=sample_id,
            hits=result.hits,
            false_alarms=result.false_alarms,
            score=result.score,
            passed=result.passed,
        )
    )
    if engagement_id is not None:
        audit.record(
            session,
            engagement_id=engagement_id,
            actor_id=actor.id,
            module=MODULE,
            action="trainer.scored",
            payload={"sample_id": sample_id, "score": result.score, "passed": result.passed},
        )
    session.commit()
    return result


def score_callback(
    session: Session,
    actor: User,
    scenario_id: str,
    action: str,
    number: str | None,
    engagement_id: int | None,
) -> callback.CallbackResult:
    """Score a Callback Drill answer. It counts as a trainer attempt for the engagement."""
    drill_file = callback.load()
    scenario = drill_file.by_id().get(scenario_id)
    if scenario is None:
        raise HTTPException(status_code=404, detail="callback_scenario_not_found")
    if action not in {a.id for a in drill_file.actions}:
        raise HTTPException(status_code=422, detail="unknown_action")
    if engagement_id is not None:
        commission.get_engagement(session, engagement_id)
    result = callback.score(drill_file, scenario, action, number)
    hits = int(result.action_ok) + int(result.number_ok)
    session.add(
        TrainerAttempt(
            engagement_id=engagement_id,
            user_id=actor.id,
            sample_id=scenario_id,
            hits=hits,
            false_alarms=2 - hits,
            score=hits,
            passed=result.passed,
        )
    )
    if engagement_id is not None:
        audit.record(
            session,
            engagement_id=engagement_id,
            actor_id=actor.id,
            module=MODULE,
            action="callback.scored",
            payload={"scenario_id": scenario_id, "passed": result.passed},
        )
    session.commit()
    return result


def trainer_stats(session: Session, engagement_id: int) -> TrainerStats:
    attempts = session.exec(
        select(TrainerAttempt).where(TrainerAttempt.engagement_id == engagement_id)
    ).all()
    n = len(attempts)
    passed = sum(1 for a in attempts if a.passed)
    return TrainerStats(
        attempts=n,
        passed=passed,
        pass_rate=round(passed / n, 3) if n else 0.0,
        mean_score=round(sum(a.score for a in attempts) / n, 2) if n else 0.0,
    )


def target_names(session: Session, engagement_id: int) -> dict[int, str]:
    return {
        t.id: t.name
        for t in session.exec(select(Target).where(Target.engagement_id == engagement_id)).all()
        if t.id is not None
    }


# --- The Map: Navigator layer export ----------------------------------------


def navigator_layer(session: Session, engagement_id: int, kind: str) -> dict[str, Any]:
    """An ATT&CK (`kind="attack"`) or ATLAS (`kind="atlas"`) Navigator layer for the engagement."""
    eng = commission.get_engagement(session, engagement_id)
    if kind == "attack":
        return navigator.attack_layer(coverage(session, engagement_id), eng.name)
    if kind == "atlas":
        runs = mirage.list_runs(session, engagement_id)
        latest = runs[0] if runs else None
        return navigator.atlas_layer(
            engagement_id,
            eng.name,
            list(latest.results_json) if latest else [],
            latest.id if latest else None,
        )
    raise HTTPException(status_code=404, detail="unknown_layer")
