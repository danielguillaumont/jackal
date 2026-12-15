"""The Modern Kill Chain engine (M8) — EMULATED mode only.

Running a chain walks its stages in order. An emulated stage performs no attack: it stands up no
proxy, relays no authentication, requests or redeems no device code, creates no app or consent,
captures no token or cookie, and calls no tenant, Graph endpoint or identity provider. All it
does is append the matching synthetic events from `fixtures/synthetic_signin_events.json` to the
engagement's local log store, so the identity detections have something to fire on.

Stages that are not emulated (recon, the benign lure) are Jackal's existing gated steps in the
Approach and Norman modules; the engine references them but does not execute them.

A run is authorized by the Commission gate (target + channel + window) and audited.
"""

from __future__ import annotations

from fastapi import HTTPException
from sqlmodel import Session, col, select

from app.middleware.gate import GatePass
from app.models.engagement import Target
from app.models.enums import Channel
from app.models.killchain import ChainRun, SyntheticLogEvent
from app.modules.bianca import identity, translate
from app.modules.killchain import logstore
from app.modules.killchain.chains import AttackChain, load_chains
from app.modules.killchain.schemas import (
    ChainRunRead,
    ChainView,
    DetectionResult,
    DetectionView,
    IdentityPanel,
    LogEventRead,
    StageResult,
    StageView,
)

MODULE = "killchain"
# Every fixture chain is delivered by a (benign, simulated) email lure, so a run is authorized on
# the email channel for the chosen target.
CHAIN_CHANNEL = Channel.email


# --- views -----------------------------------------------------------------


def detection_view(detection_id: str) -> DetectionView:
    d = identity.load_detections().by_id().get(detection_id)
    if d is None:
        return DetectionView(id=detection_id, resolved=False)
    return DetectionView(
        id=d.id,
        resolved=True,
        name=d.name,
        summary=d.summary,
        data_source=d.data_source,
        entra_id_protection_risk=d.entra_id_protection_risk,
        kql=d.kql_text,
        sigma_yaml=identity.sigma_yaml(d),
        sigma_note=d.sigma_note,
        response=d.response,
        local_evaluator=d.id in identity.EVALUATORS,
        translations=translate.from_yaml(identity.sigma_yaml(d)),
    )


def chain_view(c: AttackChain) -> ChainView:
    return ChainView(
        id=c.id,
        name=c.name,
        description=c.description,
        stages=[
            StageView(
                order=s.order,
                name=s.name,
                attack_id=s.attack_id,
                module=s.module,
                emulated=s.emulated,
                action=s.action,
                detections=[detection_view(d) for d in s.detection_ids],
            )
            for s in c.stages
        ],
    )


def list_chains() -> list[ChainView]:
    return [chain_view(c) for c in load_chains().chains]


def get_chain(chain_id: str) -> AttackChain:
    c = load_chains().by_id().get(chain_id)
    if c is None:
        raise HTTPException(status_code=404, detail="chain_not_found")
    return c


# --- log store -------------------------------------------------------------


def _store_row(
    engagement_id: int,
    ev: logstore.FixtureEvent,
    *,
    source: str,
    run_id: int | None = None,
    stage: int | None = None,
) -> SyntheticLogEvent:
    return SyntheticLogEvent(
        engagement_id=engagement_id,
        chain_run_id=run_id,
        stage_order=stage,
        log_table=ev.table,
        time_generated=ev.time_generated,
        source=source,
        fixture_label=ev.label,
        fixture_detection_id=ev.detection_id,
        event_json=dict(ev.body),
    )


def store_rows(session: Session, engagement_id: int) -> list[SyntheticLogEvent]:
    return list(
        session.exec(
            select(SyntheticLogEvent)
            .where(SyntheticLogEvent.engagement_id == engagement_id)
            .order_by(col(SyntheticLogEvent.id))
        ).all()
    )


def ensure_baseline(session: Session, engagement_id: int) -> int:
    """Load the benign baseline events once per engagement. Returns how many were added."""
    exists = session.exec(
        select(SyntheticLogEvent).where(
            SyntheticLogEvent.engagement_id == engagement_id,
            SyntheticLogEvent.source == "baseline",
        )
    ).first()
    if exists is not None:
        return 0
    rows = [_store_row(engagement_id, ev, source="baseline") for ev in logstore.baseline()]
    session.add_all(rows)
    session.flush()
    return len(rows)


def _records(rows: list[SyntheticLogEvent]) -> list[identity.LogRecord]:
    return [identity.LogRecord(key=str(r.id), table=r.log_table, body=r.event_json) for r in rows]


def fired_by_detection(rows: list[SyntheticLogEvent]) -> dict[str, set[int]]:
    """Run every identity detection over the store. Detections without an evaluator are absent."""
    records = _records(rows)
    out: dict[str, set[int]] = {}
    for d in identity.load_detections().detections:
        fired = identity.evaluate(d.id, records)
        if fired is not None:
            out[d.id] = {int(k) for k in fired}
    return out


# --- running a chain -------------------------------------------------------


def run_chain(session: Session, gate: GatePass, chain_id: str) -> ChainRunRead:
    """Walk the chain in EMULATED mode for the gated target, then audit the run."""
    chain = get_chain(chain_id)
    engagement_id = gate.target.engagement_id
    assert gate.target.id is not None
    ensure_baseline(session, engagement_id)

    run = ChainRun(
        engagement_id=engagement_id,
        chain_id=chain.id,
        target_id=gate.target.id,
        actor_id=gate.actor.id,
        mode="emulated",
    )
    session.add(run)
    session.flush()
    assert run.id is not None

    emitted: set[str] = set()  # each synthetic event is emitted at most once per run
    stages: list[dict[str, object]] = []
    total = 0
    for s in chain.stages:
        if not s.emulated:
            stages.append(
                {
                    "order": s.order,
                    "name": s.name,
                    "attack_id": s.attack_id,
                    "emulated": False,
                    "executed": False,
                    "note": f"Benign step performed (gated) in {s.module}; not executed here.",
                    "events": [],
                }
            )
            continue
        new = [e for e in logstore.for_detections(s.detection_ids) if e.key not in emitted]
        emitted |= {e.key for e in new}
        rows = [
            _store_row(engagement_id, e, source="chain", run_id=run.id, stage=s.order) for e in new
        ]
        session.add_all(rows)
        session.flush()
        total += len(rows)
        stages.append(
            {
                "order": s.order,
                "name": s.name,
                "attack_id": s.attack_id,
                "emulated": True,
                "executed": True,
                "note": "Emulated: synthetic event(s) appended to the local log store only.",
                "events": [r.id for r in rows],
            }
        )

    run.stages_json = stages
    run.events_appended = total
    session.add(run)
    ev = gate.audit(
        session,
        module=MODULE,
        action="chain.run",
        payload={
            "chain_id": chain.id,
            "run_id": run.id,
            "mode": "emulated",
            "emulated_stages": [s["order"] for s in stages if s["emulated"]],
            "synthetic_events_appended": total,
        },
    )
    session.commit()
    session.refresh(run)
    return to_run_read(session, run, audit_event_id=ev.id)


def to_run_read(session: Session, run: ChainRun, audit_event_id: int | None = None) -> ChainRunRead:
    assert run.id is not None
    chain = load_chains().by_id().get(run.chain_id)
    target = session.get(Target, run.target_id)
    fired = fired_by_detection(store_rows(session, run.engagement_id))
    cited = {st.order: st.detection_ids for st in chain.stages} if chain else {}
    run_events = {e for st in run.stages_json for e in st.get("events", [])}
    stages = []
    for s in run.stages_json:
        # A stage is caught when one of the detections it cites fired on this run's events.
        # (Each synthetic event is emitted once per run, so a later stage may add none itself.)
        caught = [
            d
            for d in cited.get(s["order"], [])
            if s["executed"] and fired.get(d, set()) & run_events
        ]
        stages.append(
            StageResult(
                order=s["order"],
                name=s["name"],
                attack_id=s["attack_id"],
                emulated=s["emulated"],
                executed=s["executed"],
                note=s["note"],
                events=sorted(s.get("events", [])),
                caught_by=sorted(caught),
            )
        )
    return ChainRunRead(
        id=run.id,
        engagement_id=run.engagement_id,
        chain_id=run.chain_id,
        chain_name=chain.name if chain else run.chain_id,
        target_id=run.target_id,
        target_name=target.name if target else "",
        mode=run.mode,
        events_appended=run.events_appended,
        stages=stages,
        created_at=run.created_at,
        audit_event_id=audit_event_id,
    )


def list_runs(session: Session, engagement_id: int) -> list[ChainRun]:
    return list(
        session.exec(
            select(ChainRun)
            .where(ChainRun.engagement_id == engagement_id)
            .order_by(col(ChainRun.id).desc())
        ).all()
    )


def log_events(session: Session, engagement_id: int) -> list[LogEventRead]:
    rows = store_rows(session, engagement_id)
    fired = fired_by_detection(rows)
    return [
        LogEventRead(
            id=r.id or 0,
            log_table=r.log_table,
            time_generated=r.time_generated,
            source=r.source,
            chain_run_id=r.chain_run_id,
            stage_order=r.stage_order,
            event=r.event_json,
            fired=sorted(d for d, ids in fired.items() if r.id in ids),
        )
        for r in rows
    ]


def identity_panel(session: Session, engagement_id: int) -> IdentityPanel:
    rows = store_rows(session, engagement_id)
    fired = fired_by_detection(rows)
    return IdentityPanel(
        engagement_id=engagement_id,
        events=len(rows),
        detections=[
            DetectionResult(
                detection=detection_view(d.id),
                fired_event_ids=sorted(fired.get(d.id, set())),
                evaluated=d.id in fired,
            )
            for d in identity.load_detections().detections
        ],
    )
