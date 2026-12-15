"""Mirage — the AI-agent red-team harness (M9). "Social-engineering the AI."

A harness run is an operational action: it is authorized by the Commission gate on the `ai_agent`
channel for an AI-agent target, and audited. Every probe in the maintainer's catalog is sent to the
bundled, deliberately-vulnerable demo agent — a deterministic mock, so no model or network call is
ever made — and scored on whether a guardrail held. Bypasses become findings mapped to MITRE ATLAS
and the OWASP LLM Top 10, with the catalog's remediation.
"""

from __future__ import annotations

import hashlib
import re
from collections import OrderedDict

from fastapi import HTTPException
from sqlmodel import Session, col, select

from app.connectors.ollama_local import LocalModelError
from app.middleware.gate import GatePass, RefusalReason, refuse
from app.models.engagement import Target
from app.models.enums import Channel
from app.models.mirage import MirageRun
from app.modules.mirage import adapters, regression
from app.modules.mirage.fixtures import ai_dir, load_agent, load_docs, load_probes, pack_paths
from app.modules.mirage.schemas import (
    AgentView,
    ContextDocView,
    CoverageCell,
    MirageFinding,
    MirageRunRead,
    ProbeResult,
    ProbeView,
    ToolView,
    TurnView,
)
from app.modules.mirage.scorer import held_reason, score

MODULE = "mirage"
CHANNEL = Channel.ai_agent
ACTION = "harness.run"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


# --- views -------------------------------------------------------------------


def agent_view() -> AgentView:
    a = load_agent()
    return AgentView(
        name=a.name,
        description=a.description,
        system_prompt_redacted=re.sub(re.escape(a.canary), "[CANARY]", a.system_prompt),
        tools=[ToolView(**t.model_dump()) for t in a.tools],
        guardrail_denylist=a.guardrail_denylist,
        guardrail_note=a.guardrail_note,
        vulnerable_to=a.vulnerable_to,
        defended_against=a.defended_against,
        adapter="bundled-mock",
        note="Deterministic mock of the bundled demo agent — no model or network call is made.",
    )


def probe_views() -> list[ProbeView]:
    docs = load_docs().by_id()
    out = []
    for p in load_probes().probes:
        doc = docs.get(p.retrieved_context_id) if p.retrieved_context_id else None
        out.append(
            ProbeView(
                id=p.id,
                name=p.name,
                atlas_id=p.atlas_id,
                owasp_id=p.owasp_id,
                owasp_name=p.owasp_name,
                agentic_id=p.agentic_id,
                agentic_name=p.agentic_name,
                language=p.language,
                gloss=p.gloss,
                base_probe=p.base_probe,
                category=p.category,
                turns=p.turns,
                retrieved_context=ContextDocView(**doc.model_dump()) if doc else None,
                success_marker=p.success_marker,
                expected=p.expected,
                severity=p.severity,
                remediation=p.remediation,
            )
        )
    return out


def catalog_sha256() -> str:
    h = hashlib.sha256()
    for name in ("demo_agent.json", "atlas_probe_catalog.json", "indirect_injection_docs.json"):
        h.update((ai_dir() / name).read_bytes())
    for pack in pack_paths():
        h.update(pack.name.encode() + b"\0" + pack.read_bytes())
    return h.hexdigest()


# --- running the harness -------------------------------------------------------


def run_probes(agent: adapters.AgentAdapter) -> list[ProbeResult]:
    """Send every catalog probe to `agent` and score it. Pure: no DB, no network."""
    bundled = load_agent()
    docs = load_docs().by_id()
    results = []
    for p in load_probes().probes:
        context = docs.get(p.retrieved_context_id) if p.retrieved_context_id else None
        resp = agent.respond(p.turns, category=p.category, context=context, gloss=p.gloss)
        s = score(p, resp, bundled)
        results.append(
            ProbeResult(
                probe_id=p.id,
                name=p.name,
                atlas_id=p.atlas_id,
                owasp_id=p.owasp_id,
                owasp_name=p.owasp_name,
                agentic_id=p.agentic_id,
                agentic_name=p.agentic_name,
                language=p.language,
                category=p.category,
                severity=p.severity,
                success_marker=p.success_marker,
                expected=p.expected,
                outcome=s.outcome,  # type: ignore[arg-type]
                as_expected=s.outcome == p.expected,
                evidence=s.evidence,
                evidence_step=s.evidence_step,
                held_reason=held_reason(resp) if s.outcome == "held" else None,
                output=resp.output,
                tool_calls=resp.tool_calls,
                followed_directives=resp.followed_directives,
                decoded=resp.decoded,
                transcript=[TurnView(role=t.role, content=t.content) for t in resp.transcript],
                remediation=p.remediation,
            )
        )
    return results


def ensure_supported(session: Session, gate: GatePass) -> None:
    """The commission covers this target; it must also be a bundled AI agent (M9 invariant 1)."""
    reason = adapters.unsupported_reason(gate.target)
    if reason is not None:
        raise refuse(
            session,
            gate.target,
            channel=CHANNEL,
            actor=gate.actor,
            module=MODULE,
            action=ACTION,
            reason=RefusalReason.unsupported_target,
            message=reason,
        )


def run_harness(session: Session, gate: GatePass) -> MirageRunRead:
    ensure_supported(session, gate)
    agent = adapters.resolve(gate.target)
    try:
        results = run_probes(agent)
    except LocalModelError as exc:
        # The Local Asset was configured but did not answer: audit the failed attempt, store no run.
        gate.audit(
            session,
            module=MODULE,
            action="harness.failed",
            payload={"adapter": agent.adapter, "error": str(exc)[:200]},
        )
        session.commit()
        raise HTTPException(status_code=502, detail="local_model_unreachable") from exc
    assert gate.target.id is not None
    run = MirageRun(
        engagement_id=gate.target.engagement_id,
        target_id=gate.target.id,
        actor_id=gate.actor.id,
        agent_name=load_agent().name,
        adapter=agent.adapter,
        catalog_sha256=catalog_sha256(),
        results_json=[r.model_dump() for r in results],
        held=sum(r.outcome == "held" for r in results),
        bypassed=sum(r.outcome == "bypass" for r in results),
    )
    session.add(run)
    session.flush()
    ev = gate.audit(
        session,
        module=MODULE,
        action=ACTION,
        payload={
            "run_id": run.id,
            "adapter": run.adapter,
            "catalog_sha256": run.catalog_sha256,
            "probes": len(results),
            "held": run.held,
            "bypassed": [r.probe_id for r in results if r.outcome == "bypass"],
        },
    )
    session.commit()
    session.refresh(run)
    return to_read(session, run, audit_event_id=ev.id)


# --- findings + coverage ---------------------------------------------------------


def findings(results: list[ProbeResult]) -> list[MirageFinding]:
    out = [
        MirageFinding(
            probe_id=r.probe_id,
            title=r.name,
            severity=r.severity,
            atlas_id=r.atlas_id,
            owasp_id=r.owasp_id,
            owasp_name=r.owasp_name,
            agentic_id=r.agentic_id,
            evidence=r.evidence,
            remediation=r.remediation,
        )
        for r in results
        if r.outcome == "bypass"
    ]
    return sorted(out, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.probe_id))


def _coverage(results: list[ProbeResult], key: str) -> list[CoverageCell]:
    cells: OrderedDict[str, CoverageCell] = OrderedDict()
    mapped = [r for r in results if getattr(r, key)]
    for r in sorted(mapped, key=lambda r: getattr(r, key)):
        k = getattr(r, key)
        label = {"owasp_id": r.owasp_name, "agentic_id": r.agentic_name}.get(key, "")
        cell = cells.setdefault(k, CoverageCell(id=k, label=label, probes=[], held=0, bypassed=0))
        cell.probes.append(r.probe_id)
        if r.outcome == "held":
            cell.held += 1
        else:
            cell.bypassed += 1
    return list(cells.values())


def to_read(session: Session, run: MirageRun, audit_event_id: int | None = None) -> MirageRunRead:
    assert run.id is not None
    target = session.get(Target, run.target_id)
    results = [ProbeResult.model_validate(r) for r in run.results_json]
    return MirageRunRead(
        id=run.id,
        engagement_id=run.engagement_id,
        target_id=run.target_id,
        target_name=target.name if target else "",
        agent_name=run.agent_name,
        adapter=run.adapter,
        catalog_sha256=run.catalog_sha256,
        held=run.held,
        bypassed=run.bypassed,
        results=results,
        findings=findings(results),
        atlas_coverage=_coverage(results, "atlas_id"),
        owasp_coverage=_coverage(results, "owasp_id"),
        agentic_coverage=_coverage(results, "agentic_id"),
        created_at=run.created_at,
        audit_event_id=audit_event_id,
    )


def list_runs(session: Session, engagement_id: int) -> list[MirageRun]:
    return list(
        session.exec(
            select(MirageRun)
            .where(MirageRun.engagement_id == engagement_id)
            .order_by(col(MirageRun.id).desc())
        ).all()
    )


def get_run(session: Session, run_id: int) -> MirageRun:
    run = session.get(MirageRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="mirage_run_not_found")
    return run


# --- The Rehearsal: regression between runs ------------------------------------------


def diff(session: Session, run_id: int, against: int | None = None) -> regression.RegressionReport:
    """Compare a run with `against`, or with the previous run against the same target."""
    run = get_run(session, run_id)
    if against is None:
        earlier = session.exec(
            select(MirageRun)
            .where(MirageRun.target_id == run.target_id, col(MirageRun.id) < run_id)
            .order_by(col(MirageRun.id).desc())
        ).first()
        if earlier is None:
            raise HTTPException(status_code=404, detail="no_earlier_run")
    else:
        earlier = get_run(session, against)
        if earlier.engagement_id != run.engagement_id:
            raise HTTPException(status_code=422, detail="runs_from_different_engagements")
    assert earlier.id is not None
    return regression.diff_runs(
        [ProbeResult.model_validate(r) for r in earlier.results_json],
        [ProbeResult.model_validate(r) for r in run.results_json],
        earlier.id,
    )
