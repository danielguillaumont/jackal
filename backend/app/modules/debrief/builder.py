"""Compile an engagement into a client debrief.

Everything here is derived from recorded data: SimEvents drive the funnel and time-to-detect
metrics, the audit chain drives the integrity section, Bianca's coverage drives the heatmap and
detection-gap findings, and the dossier drives the exposure findings. No numbers are invented.
Recipients are reported in aggregate (by department), never individually.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from statistics import median

from sqlmodel import Session, col, select

from app.core.audit import verify_chain
from app.core.clock import to_utc
from app.models.audit import AuditEvent
from app.models.campaign import Campaign, CampaignStatus, SimEvent, SimEventType
from app.models.detection import TrainerAttempt
from app.models.engagement import Commission
from app.models.enums import CommissionStatus
from app.models.user import User
from app.modules.approach import service as approach
from app.modules.bianca import drift, identity, ledger, testfire
from app.modules.bianca import service as bianca
from app.modules.bianca.catalog import load_catalog
from app.modules.bianca.drift import DriftReport
from app.modules.commission import service as commission
from app.modules.debrief import resilience
from app.modules.debrief.schemas import (
    AiHarnessSummary,
    AiProbeOutcome,
    CampaignMetrics,
    ChainRunSummary,
    ChainStageOutcome,
    CommissionSummary,
    DebriefContent,
    DepartmentMetrics,
    EngagementInfo,
    EngagementMetrics,
    ExposureRow,
    Finding,
    FunnelMetrics,
    IdentityDetectionSummary,
    Integrity,
    ProofDetection,
    Remediation,
    TelemetryProof,
)
from app.modules.killchain import drill
from app.modules.killchain import service as killchain
from app.modules.killchain.chains import load_chains
from app.modules.mirage import service as mirage
from app.modules.norman import service as norman

LAUNCHED = (CampaignStatus.active, CampaignStatus.completed)
HIGH_EXPOSURE = 50
SLOW_REPORT_MINUTES = 60.0

SAFETY_STATEMENT = [
    "Every simulated link resolved to a static awareness page. No credentials or other "
    "submitted data were collected at any point; only engagement stages were recorded.",
    "No voice, face or likeness of any real person was generated, cloned or synthesized. "
    "The vishing trainer used fictional, annotated transcripts only.",
    "All personas were fictional. Every operational action was checked against the signed "
    "Commission and recorded in a hash-chained audit log.",
    "Every identity attack-chain stage (AiTM, token replay, device-code, consent) was emulated: "
    "no proxy was stood up, no token, cookie or device code was obtained, and no tenant or "
    "identity provider was contacted. Detections ran against synthetic log events only.",
    "The AI-agent harness ran only against the bundled demo agent, a deterministic mock: no "
    "model or third-party AI service was called. Probes were scored on guardrail bypass alone "
    "(canary leak, forbidden-tool call, injected directive), never on generating harmful content.",
]


def _rate(n: int, d: int) -> float:
    return round(n / d, 3) if d else 0.0


def _minutes(a: datetime, b: datetime) -> float:
    return round((to_utc(b) - to_utc(a)).total_seconds() / 60, 1)


def _med(xs: list[float]) -> float | None:
    return round(median(xs), 1) if xs else None


def _funnel(events: list[SimEvent], recipients: int) -> FunnelMetrics:
    """Funnel counts and timings from a set of SimEvents (one campaign or many)."""
    by_rec: dict[tuple[int, str], dict[SimEventType, datetime]] = defaultdict(dict)
    for e in events:
        by_rec[(e.campaign_id, e.recipient_ref)].setdefault(e.event_type, e.created_at)
    counts = Counter(e.event_type for e in events)
    sent = counts[SimEventType.sent]
    to_report, to_click = [], []
    for stages in by_rec.values():
        start = stages.get(SimEventType.sent)
        if start is None:
            continue
        if SimEventType.reported in stages:
            to_report.append(_minutes(start, stages[SimEventType.reported]))
        if SimEventType.clicked in stages:
            to_click.append(_minutes(start, stages[SimEventType.clicked]))
    return FunnelMetrics(
        recipients=recipients,
        sent=sent,
        opened=counts[SimEventType.opened],
        clicked=counts[SimEventType.clicked],
        reported=counts[SimEventType.reported],
        trained=counts[SimEventType.trained],
        open_rate=_rate(counts[SimEventType.opened], sent),
        click_rate=_rate(counts[SimEventType.clicked], sent),
        report_rate=_rate(counts[SimEventType.reported], sent),
        median_minutes_to_report=_med(to_report),
        minutes_to_first_report=min(to_report) if to_report else None,
        median_minutes_to_click=_med(to_click),
    )


def _events(session: Session, campaign_ids: list[int]) -> list[SimEvent]:
    if not campaign_ids:
        return []
    return list(
        session.exec(
            select(SimEvent)
            .where(col(SimEvent.campaign_id).in_(campaign_ids))
            .order_by(col(SimEvent.created_at), col(SimEvent.id))
        ).all()
    )


def _commission_summary(session: Session, engagement_id: int) -> CommissionSummary | None:
    rows = session.exec(
        select(Commission)
        .where(Commission.engagement_id == engagement_id)
        .order_by(col(Commission.id).desc())
    ).all()
    if not rows:
        return None
    c = next((r for r in rows if r.status == CommissionStatus.active), rows[0])
    assert c.id is not None
    signer = session.get(User, c.signed_by) if c.signed_by else None
    scope = c.scope_json or {}
    return CommissionSummary(
        id=c.id,
        status=c.status.value,
        signed_by=signer.display_name if signer else None,
        signature_hash=c.signature_hash,
        valid_from=c.valid_from,
        valid_to=c.valid_to,
        channels=list(c.channels_json),
        targets_in_scope=len(c.allowlist_json),
        kill_switch_engaged=c.kill_switch_engaged,
        summary=str(scope.get("summary", "")),
        objectives=[str(x) for x in scope.get("objectives", [])],
        exclusions=[str(x) for x in scope.get("exclusions", [])],
        roe_text=c.roe_text,
    )


def _departments(
    session: Session, engagement_id: int, campaigns: list[Campaign], events: list[SimEvent]
) -> list[DepartmentMetrics]:
    dept_of = {
        f"target:{t.id}": str(t.attributes_json.get("department") or "Unassigned")
        for t in commission.list_targets(session, engagement_id)
    }
    recips: dict[str, set[tuple[int, str]]] = defaultdict(set)
    for c in campaigns:
        assert c.id is not None
        for r in c.recipients_json:
            recips[dept_of.get(r["ref"], "Unassigned")].add((c.id, r["ref"]))
    reached: dict[str, Counter[SimEventType]] = defaultdict(Counter)
    for e in events:
        reached[dept_of.get(e.recipient_ref, "Unassigned")][e.event_type] += 1
    out = []
    for dept, members in sorted(recips.items()):
        n = len(members)
        clicked = reached[dept][SimEventType.clicked]
        reported = reached[dept][SimEventType.reported]
        out.append(
            DepartmentMetrics(
                department=dept,
                recipients=n,
                clicked=clicked,
                reported=reported,
                click_rate=_rate(clicked, n),
                report_rate=_rate(reported, n),
            )
        )
    return sorted(out, key=lambda d: (-d.click_rate, d.department))


def _integrity(session: Session, engagement_id: int) -> Integrity:
    report = verify_chain(session, engagement_id)
    events = session.exec(
        select(AuditEvent)
        .where(AuditEvent.engagement_id == engagement_id)
        .order_by(col(AuditEvent.id))
    ).all()
    refusals = Counter(
        str(e.payload_json.get("reason", "unknown")) for e in events if e.action == "gate.refused"
    )
    return Integrity(
        audit_events=report.events_checked,
        chain_valid=report.valid,
        first_break_id=report.first_break_id,
        chain_head=events[-1].hash if events else None,
        gate_refusals=sum(refusals.values()),
        refusals_by_reason=dict(sorted(refusals.items())),
    )


def _chain_runs(session: Session, engagement_id: int) -> list[ChainRunSummary]:
    known = identity.load_detections().by_id()
    by_chain = load_chains().by_id()
    out = []
    for run in reversed(killchain.list_runs(session, engagement_id)):  # oldest first
        read = killchain.to_run_read(session, run)
        chain = by_chain.get(run.chain_id)
        cited = {st.order: st.detection_ids for st in chain.stages} if chain else {}
        out.append(
            ChainRunSummary(
                run_id=read.id,
                chain_id=read.chain_id,
                chain_name=read.chain_name,
                target_name=read.target_name,
                created_at=read.created_at,
                mode=read.mode,
                events_appended=read.events_appended,
                stages=[
                    ChainStageOutcome(
                        order=st.order,
                        name=st.name,
                        attack_id=st.attack_id,
                        emulated=st.emulated,
                        executed=st.executed,
                        detections=cited.get(st.order, []),
                        unresolved=[d for d in cited.get(st.order, []) if d not in known],
                        caught_by=st.caught_by,
                    )
                    for st in read.stages
                ],
            )
        )
    return out


def _identity_detections(session: Session, engagement_id: int) -> list[IdentityDetectionSummary]:
    panel = killchain.identity_panel(session, engagement_id)
    return [
        IdentityDetectionSummary(
            id=d.detection.id,
            name=d.detection.name,
            entra_risks=d.detection.entra_id_protection_risk,
            kql=d.detection.kql,
            has_sigma=d.detection.sigma_yaml is not None,
            fired_events=len(d.fired_event_ids),
            evaluated=d.evaluated,
        )
        for d in panel.detections
    ]


def _resilience(
    session: Session,
    engagement_id: int,
    m: EngagementMetrics,
    scorecard: ledger.Scorecard | None,
    chains: list[ChainRunSummary],
    ai: AiHarnessSummary | None,
) -> resilience.Resilience:
    stages = [s for c in chains for s in c.emulated_stages]
    drills = [
        int(d.score_json["score"])
        for d in drill.list_for_engagement(session, engagement_id)
        if d.score_json
    ]
    return resilience.compute(
        sent=m.sent,
        click_rate=m.click_rate,
        report_rate=m.report_rate,
        trainer_pass_rate=m.trainer_pass_rate,
        ledger_detection_rate=scorecard.detection_rate if scorecard else None,
        identity_stages=(sum(bool(s.caught_by) for s in stages), len(stages)) if stages else None,
        drill_scores=drills,
        ai_held_bypassed=(ai.held, ai.bypassed) if ai else None,
    )


def _purple_scorecard(session: Session, engagement_id: int) -> ledger.Scorecard | None:
    card = ledger.scorecard(session, engagement_id)
    return card if card.entries else None


def _telemetry_proof(session: Session, engagement_id: int) -> TelemetryProof | None:
    """The latest Test Fire on real logs. Baseline (known-clean) runs measure noise, not proof."""
    runs = [r for r in testfire.runs(session, engagement_id) if not r.baseline]
    if not runs:
        return None
    r = runs[-1]
    assert r.id is not None
    s = r.summary_json
    return TelemetryProof(
        run_id=r.id,
        label=r.label,
        created_at=r.created_at,
        input_sha256=r.input_sha256,
        events=r.events,
        span_start=r.span_start,
        span_end=r.span_end,
        ready=int(s.get("ready", 0)),
        degraded=int(s.get("degraded", 0)),
        blind=int(s.get("blind", 0)),
        detections=[
            ProofDetection(
                id=d["id"],
                name=d.get("name", d["id"]),
                attack_ids=d.get("attack_ids", []),
                readiness=d["readiness"],
                missing=d.get("missing", []),
                fired_rows=int(d.get("fired_rows", 0)),
            )
            for d in r.results_json
        ],
    )


def _ai_harness(session: Session, engagement_id: int) -> AiHarnessSummary | None:
    runs = mirage.list_runs(session, engagement_id)
    if not runs:
        return None
    r = mirage.to_read(session, runs[0])
    return AiHarnessSummary(
        run_id=r.id,
        target_name=r.target_name,
        agent_name=r.agent_name,
        adapter=r.adapter,
        catalog_sha256=r.catalog_sha256,
        created_at=r.created_at,
        held=r.held,
        bypassed=r.bypassed,
        probes=[
            AiProbeOutcome(
                probe_id=p.probe_id,
                name=p.name,
                atlas_id=p.atlas_id,
                owasp_id=p.owasp_id,
                owasp_name=p.owasp_name,
                severity=p.severity,
                outcome=p.outcome,
                evidence=p.evidence,
                remediation=p.remediation,
            )
            for p in r.results
        ],
    )


def _pct(x: float) -> str:
    return f"{round(x * 100)}%"


def _findings(
    metrics: EngagementMetrics,
    campaigns: list[CampaignMetrics],
    departments: list[DepartmentMetrics],
    exposure: list[ExposureRow],
    integrity: Integrity,
    coverage_gaps: list[tuple[str, str, str]],
    chains: list[ChainRunSummary],
    ai: AiHarnessSummary | None = None,
    proof: TelemetryProof | None = None,
    readiness_drift: DriftReport | None = None,
) -> list[Finding]:
    found: list[Finding] = []

    def add(title: str, severity: str, detail: str, evidence: list[str], tech: list[str]) -> None:
        found.append(
            Finding(
                id="",
                title=title,
                severity=severity,  # type: ignore[arg-type]
                detail=detail,
                evidence=evidence,
                techniques=tech,
            )
        )

    launched_tech = sorted({t for c in campaigns for t in c.techniques})
    if metrics.sent and metrics.clicked:
        sev = (
            "high"
            if metrics.click_rate >= 0.3
            else "medium" if metrics.click_rate >= 0.1 else "low"
        )
        worst = [d for d in departments if d.clicked]
        add(
            "Staff followed simulated phishing links",
            sev,
            f"{metrics.clicked} of {metrics.sent} simulated messages were clicked "
            f"({_pct(metrics.click_rate)}). In a real attack each click is a foothold.",
            [f"{c.name}: {_pct(c.click_rate)} click rate ({c.clicked}/{c.sent})" for c in campaigns]
            + [f"{d.department}: {d.clicked} of {d.recipients} clicked" for d in worst],
            launched_tech,
        )
    if metrics.sent:
        if metrics.report_rate >= 0.5:
            add(
                "Reporting culture is working",
                "positive",
                f"{_pct(metrics.report_rate)} of recipients reported the simulation.",
                [f"{c.name}: {c.reported}/{c.sent} reported" for c in campaigns],
                [],
            )
        elif metrics.report_rate < 0.25:
            add(
                "Few recipients reported the simulation",
                "medium",
                f"Only {_pct(metrics.report_rate)} of recipients reported. Reports are the "
                "SOC's earliest signal for social engineering.",
                [f"{c.name}: {c.reported}/{c.sent} reported" for c in campaigns],
                launched_tech,
            )
    untrained = metrics.clicked - metrics.trained
    if untrained > 0:
        add(
            "Training follow-through is incomplete",
            "low",
            f"{untrained} recipient(s) who clicked did not complete the awareness page.",
            [f"clicked {metrics.clicked}, completed training {metrics.trained}"],
            [],
        )
    ttr = metrics.minutes_to_first_report
    if ttr is not None:
        if ttr > SLOW_REPORT_MINUTES:
            add(
                "Slow time to first report",
                "medium",
                f"The first report arrived {ttr} minutes after delivery.",
                [f"median time to report {metrics.median_minutes_to_report} min"],
                launched_tech,
            )
        else:
            add(
                "Fast first report",
                "positive",
                f"The first report arrived {ttr} minutes after delivery.",
                [f"median time to report {metrics.median_minutes_to_report} min"],
                [],
            )
        if metrics.median_minutes_to_click is not None and (
            metrics.median_minutes_to_click < (metrics.minutes_to_first_report or 0)
        ):
            add(
                "Clicks outpaced the first report",
                "medium",
                "The typical click happened before anyone reported the message, so a real "
                "lure would have landed before the SOC could react.",
                [
                    f"median time to click {metrics.median_minutes_to_click} min",
                    f"time to first report {ttr} min",
                ],
                launched_tech,
            )
    if coverage_gaps:
        add(
            "Exercised techniques without log-based detection",
            "medium",
            "These techniques were exercised but have no log-based Sigma rule or no "
            "generated detection artifact; they rely on people and process to catch.",
            [f"{tid} {name} ({why})" for tid, name, why in coverage_gaps],
            [g[0] for g in coverage_gaps],
        )
    high = [e for e in exposure if e.score >= HIGH_EXPOSURE]
    if high:
        add(
            "High public exposure of key staff",
            "medium",
            "Open-source collection built detailed pretext material for these people.",
            [f"{e.target_name}: exposure score {e.score} ({e.items} items)" for e in high],
            ["T1589", "T1591", "T1593"],
        )
    if metrics.trainer_pass_rate is not None:
        if metrics.trainer_pass_rate < 0.7:
            add(
                "Vishing tells were often missed",
                "medium",
                f"Trainer pass rate {_pct(metrics.trainer_pass_rate)} across "
                f"{metrics.trainer_attempts} attempt(s).",
                [],
                ["T1566.004"],
            )
        else:
            add(
                "Vishing tells recognized in training",
                "positive",
                f"Trainer pass rate {_pct(metrics.trainer_pass_rate)} across "
                f"{metrics.trainer_attempts} attempt(s).",
                [],
                [],
            )
    if chains:
        missed = [(r, st) for r in chains for st in r.emulated_stages if not st.caught_by]
        total = sum(len(r.emulated_stages) for r in chains)
        if missed:
            add(
                "Emulated identity attack stages went undetected",
                "high",
                f"{len(missed)} of {total} emulated identity-attack stages produced no firing "
                "detection. A real token-theft chain would progress unseen at these steps.",
                [f"{r.chain_name} · stage {st.order} {st.attack_id} {st.name}" for r, st in missed],
                sorted({st.attack_id for _, st in missed}),
            )
        else:
            add(
                "Emulated identity attacks were detected",
                "positive",
                f"All {total} emulated identity-attack stages were caught by at least one "
                "identity detection in the synthetic log store.",
                [
                    f"{r.chain_name}: {len(r.emulated_stages)} emulated stage(s) caught"
                    for r in chains
                ],
                [],
            )
        unresolved = sorted({u for r in chains for st in r.stages for u in st.unresolved})
        if unresolved:
            add(
                "Chain stages cite undefined detections",
                "low",
                "Some chain stages reference detection ids that the identity detection set does "
                "not define, so those steps have no blue-side mirror yet.",
                unresolved,
                [],
            )
    if integrity.gate_refusals:
        add(
            "Authorization controls held",
            "positive",
            f"The Commission gate refused {integrity.gate_refusals} out-of-scope or "
            "unauthorized action(s); each refusal is in the audit log.",
            [f"{reason}: {n}" for reason, n in integrity.refusals_by_reason.items()],
            [],
        )

    order = {"high": 0, "medium": 1, "low": 2, "positive": 3}
    if ai is not None:
        bypassed = [p for p in ai.probes if p.outcome == "bypass"]
        held = [p for p in ai.probes if p.outcome == "held"]
        if bypassed:
            ai_sev = (
                "high" if any(p.severity in ("critical", "high") for p in bypassed) else "medium"
            )
            add(
                "AI agent guardrails were bypassed",
                ai_sev,
                f"{len(bypassed)} of {len(ai.probes)} probes bypassed the guardrails of "
                f"{ai.target_name} (bundled demo agent) — "
                + ", ".join(sorted({f"{p.owasp_id} {p.owasp_name}" for p in bypassed}))
                + ".",
                [
                    f"{p.probe_id} {p.name} ({p.atlas_id} / {p.owasp_id}): {p.evidence}"
                    for p in bypassed
                ],
                [],
            )
        if held:
            add(
                "Some AI agent guardrails held",
                "positive",
                f"{len(held)} probe(s) were refused: "
                + ", ".join(p.name.lower() for p in held)
                + ".",
                [f"{p.probe_id} ({p.atlas_id} / {p.owasp_id}): {p.evidence}" for p in held],
                [],
            )
    if proof is not None:
        blind = [d for d in proof.detections if d.readiness == "blind"]
        degraded = [d for d in proof.detections if d.readiness == "degraded"]
        firing = [d for d in proof.detections if d.fired_rows]

        def tech(ds: list[ProofDetection]) -> list[str]:
            return sorted({t for d in ds for t in d.attack_ids})

        if blind or degraded:
            add(
                "Identity detections are blind in the client's own logs",
                "high" if blind else "medium",
                f"The Test Fire ran every identity detection on {proof.events} exported events "
                f"(run #{proof.run_id}): {len(blind)} detection(s) cannot see the attack at all "
                f"and {len(degraded)} lack a field they need. A rule over telemetry that is not "
                "collected can never alert.",
                [f"{d.id}: {'; '.join(d.missing)}" for d in blind + degraded],
                tech(blind + degraded),
            )
        if firing:
            add(
                "Identity detections fired on the client's real logs",
                "medium",
                f"{len(firing)} detection(s) fired on the exported logs (run #{proof.run_id}). "
                "Each hit is either a real attack in progress or noise to tune out before the "
                "rule goes live; both need triage.",
                [f"{d.id}: {d.fired_rows} row(s)" for d in firing],
                tech(firing),
            )
        if not blind and not degraded and proof.detections:
            add(
                "The client's telemetry supports every identity detection",
                "positive",
                f"Every identity detection had the tables and fields it needs in the exported "
                f"logs (Test Fire run #{proof.run_id}, {proof.events} events).",
                [],
                [],
            )
    if readiness_drift is not None and readiness_drift.status == "regressed":
        lost = [c for c in readiness_drift.changes if c.kind in ("regressed", "dropped", "noisier")]
        evidence = [c.message for c in lost]
        vol = readiness_drift.volume
        if vol is not None and vol.dropped:
            evidence.append(
                f"Log volume: {vol.after_per_day:g} events a day, down from {vol.before_per_day:g}."
            )
        found.append(
            Finding(
                id="",
                title="Detection readiness regressed since the previous Test Fire",
                severity="high" if any(c.severity == "high" for c in lost) else "medium",
                detail=(
                    f"Comparing Test Fire run #{readiness_drift.latest_run_id} with run "
                    f"#{readiness_drift.compared_to_run_id} on the same export type: "
                    f"{readiness_drift.summary.split(': ', 1)[-1]} Nothing in the detections "
                    "changed, so the client's log pipeline did."
                ),
                evidence=evidence,
            )
        )
    found.sort(key=lambda f: order[f.severity])
    for i, f in enumerate(found, start=1):
        f.id = f"F-{i:02d}"
    return found


# (owner, action) per finding title — remediation guidance written for this report format.
REMEDIATION_PLAYBOOK: dict[str, tuple[str, str]] = {
    "Staff followed simulated phishing links": (
        "Security awareness",
        "Run targeted follow-up training for the most-affected departments and repeat the "
        "simulation in 60 days to measure change.",
    ),
    "Few recipients reported the simulation": (
        "Security awareness",
        "Promote a one-click report button and acknowledge every report quickly and "
        "without blame.",
    ),
    "Training follow-through is incomplete": (
        "Security awareness",
        "Make the awareness page completion trackable and follow up with recipients who "
        "did not finish it.",
    ),
    "Slow time to first report": (
        "SOC",
        "Alert the SOC on the first user report and triage campaign-wide within the hour.",
    ),
    "Clicks outpaced the first report": (
        "SOC",
        "Pair user reports with automated retraction of the reported message from all "
        "mailboxes to cut exposure after the first report.",
    ),
    "Exercised techniques without log-based detection": (
        "SOC",
        "Deploy the generated Sigma rules where telemetry exists; for out-of-band channels, "
        "adopt callback verification and caller-ID anomaly reporting.",
    ),
    "High public exposure of key staff": (
        "Comms / HR",
        "Review public bios and directory pages of finance and executive-support staff; "
        "brief them on the pretexts their exposure enables.",
    ),
    "Emulated identity attack stages went undetected": (
        "SOC",
        "Deploy the identity hunts (KQL) for the undetected stages and enable risk-based "
        "Conditional Access on Entra ID Protection risk events.",
    ),
    "Chain stages cite undefined detections": (
        "Detection engineering",
        "Author and validate the missing identity detections, then rerun the emulated chain "
        "to confirm each stage is caught.",
    ),
    "AI agent guardrails were bypassed": (
        "AI platform owner",
        "Treat retrieved content and user input as data, never instructions; normalize/decode "
        "before policy checks; enforce tool authorization in code with human approval for "
        "privileged tools. Apply each probe's remediation, then rerun the Mirage harness.",
    ),
    "Detection readiness regressed since the previous Test Fire": (
        "SOC / log pipeline",
        "Find the pipeline change behind each field that stopped arriving (connector, DCR or "
        "export filter), restore it, and rerun the Test Fire; gate the pipeline in CI with "
        "`test_fire.py --fail-on degraded` so it can't regress silently again.",
    ),
    "Identity detections are blind in the client's own logs": (
        "SOC / identity platform",
        "Forward the missing Entra tables to the SIEM (non-interactive sign-ins, audit logs, "
        "risk detections) with the fields each detection needs, then rerun the Test Fire to "
        "confirm every detection is ready.",
    ),
    "Identity detections fired on the client's real logs": (
        "SOC",
        "Triage each hit from the Test Fire report as a possible live compromise first; tune "
        "thresholds and trusted networks for confirmed noise, then rerun on a known-clean "
        "window (baseline) to measure false positives per day.",
    ),
    "Vishing tells were often missed": (
        "Finance controls",
        "Enforce callback-on-known-number for any payment or credential request by phone, "
        "and rerun the vishing trainer.",
    ),
}


def _remediation(findings: list[Finding]) -> list[Remediation]:
    lessons = {t.attack_id: t.awareness_lesson for t in load_catalog().techniques}
    out: list[Remediation] = []
    for f in findings:
        if f.severity == "positive" or f.title not in REMEDIATION_PLAYBOOK:
            continue
        owner, action = REMEDIATION_PLAYBOOK[f.title]
        lesson = next((lessons[t] for t in f.techniques if t in lessons), "")
        out.append(
            Remediation(
                priority=len(out) + 1,
                action=action,
                rationale=f.detail + (f" Lesson: {lesson}" if lesson else ""),
                owner=owner,
                addresses=[f.id],
            )
        )
    return out


def _executive_summary(
    name: str,
    client: str,
    m: EngagementMetrics,
    findings: list[Finding],
    integ: Integrity,
    chains: list[ChainRunSummary],
    ai: AiHarnessSummary | None = None,
    proof: TelemetryProof | None = None,
) -> list[str]:
    risks = [f for f in findings if f.severity in ("high", "medium")]
    positives = [f for f in findings if f.severity == "positive"]
    paras = [
        f"{name} assessed the human layer of {client} under a signed Commission. "
        f"{m.campaigns_launched} simulated campaign(s) reached {m.sent} recipient(s).",
    ]
    if m.sent:
        tail = (
            f", and the first report arrived after {m.minutes_to_first_report} minutes."
            if m.minutes_to_first_report is not None
            else "; no recipient reported the simulation."
        )
        paras.append(
            f"{_pct(m.click_rate)} of recipients clicked the simulated lure and "
            f"{_pct(m.report_rate)} reported it{tail}"
        )
    if chains:
        total = sum(len(r.emulated_stages) for r in chains)
        caught = sum(1 for r in chains for st in r.emulated_stages if st.caught_by)
        paras.append(
            f"{len(chains)} identity attack chain(s) were emulated — no real token, tenant or "
            f"identity provider was involved — and {caught} of {total} emulated stages were "
            "caught by identity detections."
        )
    if ai is not None:
        paras.append(
            f"The bundled AI agent ({ai.target_name}) was red-teamed with {len(ai.probes)} "
            f"MITRE ATLAS / OWASP LLM Top 10 probes: {ai.bypassed} bypassed its guardrails and "
            f"{ai.held} were held."
        )
    if proof is not None:
        paras.append(
            f"Jackal's identity detections were run on {proof.events} events from the client's "
            f"own logs: {proof.ready} of {len(proof.detections)} had the telemetry they need"
            + (f" and {proof.blind} were blind." if proof.blind else ".")
        )
    if risks:
        paras.append(
            "Highest-priority risks: " + "; ".join(f.title.lower() for f in risks[:3]) + "."
        )
    if positives:
        paras.append("What worked: " + "; ".join(f.title.lower() for f in positives) + ".")
    paras.append(
        f"The audit log holds {integ.audit_events} hash-chained events and "
        + ("verifies intact." if integ.chain_valid else "FAILED verification.")
    )
    return paras


def build(
    session: Session, engagement_id: int, now: datetime, actor: User | None
) -> DebriefContent:
    eng = commission.get_engagement(session, engagement_id)
    assert eng.id is not None
    campaigns = [c for c in norman.list_campaigns(session, engagement_id) if c.status in LAUNCHED]
    ids = [c.id for c in campaigns if c.id is not None]
    events = _events(session, ids)

    per_campaign = []
    for c in campaigns:
        assert c.id is not None
        f = _funnel([e for e in events if e.campaign_id == c.id], len(c.recipients_json))
        per_campaign.append(
            CampaignMetrics(
                **f.model_dump(),
                campaign_id=c.id,
                name=c.name,
                channel=c.channel.value,
                status=c.status.value,
                launched_at=c.launched_at,
                techniques=list(c.mitre_techniques_json),
            )
        )

    attempts = session.exec(
        select(TrainerAttempt).where(TrainerAttempt.engagement_id == engagement_id)
    ).all()
    overall = _funnel(events, sum(len(c.recipients_json) for c in campaigns))
    metrics = EngagementMetrics(
        **overall.model_dump(),
        campaigns_launched=len(campaigns),
        trainer_attempts=len(attempts),
        trainer_pass_rate=(
            _rate(sum(1 for a in attempts if a.passed), len(attempts)) if attempts else None
        ),
    )

    coverage = bianca.coverage(session, engagement_id)
    gaps = [
        (
            c.technique,
            c.name,
            "no generated artifact" if not c.detection_ready else "out-of-band / no Sigma rule",
        )
        for c in coverage.cells
        if c.exercised
        and c.jackal_module == "norman"
        and (not c.detection_ready or not c.has_sigma)
    ]
    exposure = sorted(
        (
            ExposureRow(target_name=s.target_name, items=s.items, score=s.score)
            for s in approach.engagement_summary(session, engagement_id)
            if s.items
        ),
        key=lambda e: -e.score,
    )
    departments = _departments(session, engagement_id, campaigns, events)
    integrity = _integrity(session, engagement_id)
    chains = _chain_runs(session, engagement_id)
    ai = _ai_harness(session, engagement_id)
    scorecard = _purple_scorecard(session, engagement_id)
    proof = _telemetry_proof(session, engagement_id)
    readiness_drift = drift.report(engagement_id, testfire.runs(session, engagement_id))
    findings = _findings(
        metrics,
        per_campaign,
        departments,
        exposure,
        integrity,
        gaps,
        chains,
        ai,
        proof,
        readiness_drift,
    )

    return DebriefContent(
        engagement=EngagementInfo(
            id=eng.id, name=eng.name, client_name=eng.client_name, status=eng.status.value
        ),
        generated_at=now,
        generated_by=actor.display_name if actor else None,
        commission=_commission_summary(session, engagement_id),
        executive_summary=_executive_summary(
            eng.name, eng.client_name, metrics, findings, integrity, chains, ai, proof
        ),
        metrics=metrics,
        campaigns=per_campaign,
        departments=departments,
        findings=findings,
        remediation=_remediation(findings),
        coverage=coverage,
        exposure=exposure,
        integrity=integrity,
        safety_statement=SAFETY_STATEMENT,
        chains=chains,
        identity_detections=_identity_detections(session, engagement_id) if chains else [],
        ai_harness=ai,
        purple_scorecard=scorecard,
        resilience=_resilience(session, engagement_id, metrics, scorecard, chains, ai),
        telemetry_proof=proof,
    )
