"""Operator assist (M9 feature E): pretext drafting, OSINT summarization, report synthesis.

Target-specific drafts are operational: they go through the Commission gate (OSINT summaries on
`osint`, pretext drafts on the delivery channel) and are audited. A report synthesis covers the
whole engagement, so it is audited but not target-gated. Drafts are simulation copy for the
authorized engagement only. Pretext drafts come from Jackal's benign built-in templates (their link
is always the static training page) and every draft passes `assert_benign`.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import HTTPException
from sqlmodel import Session

from app.core import audit
from app.middleware.gate import GatePass
from app.models.campaign import PretextTemplate
from app.models.enums import Channel
from app.models.user import User
from app.modules.approach import service as approach
from app.modules.assist.backends import (
    AssistBackend,
    AssistModelUnavailable,
    AssistNotConfiguredError,
    AssistOutputRefused,
    AssistRequest,
    Fact,
    Task,
    assert_benign,
)
from app.modules.assist.schemas import AssistDraft
from app.modules.commission import service as commission
from app.modules.killchain import service as killchain
from app.modules.mirage import service as mirage
from app.modules.norman import service as norman
from app.modules.norman import training

MODULE = "assist"
ACTION = "assist.draft"
REFUSED = "assist.refused"
LABEL = "Simulation copy for the authorized engagement only. Not for real-world use."
TRAINING_LINK = "[training link: static awareness page]"

# Which dossier data types support a built-in template's variables and theme. Used to pick, and
# explain, the best-supported benign template for a target.
VARIABLE_SUPPORT: dict[str, tuple[str, ...]] = {
    "vendor": ("vendor_relationship",),
    "event": ("event_attendance", "travel_pattern"),
}
THEME_SUPPORT: dict[str, tuple[str, ...]] = {
    "supplier": ("vendor_relationship", "approval_authority"),
    "service desk": ("tech_stack", "reporting_line"),
    "travel": ("travel_pattern", "event_attendance"),
    "payment": ("approval_authority", "vendor_relationship"),
}


def facts_for(session: Session, target_id: int) -> list[Fact]:
    d = approach.dossier(session, target_id)
    return [Fact(i.data_type, i.value, i.confidence, i.citation) for i in d.items]


@dataclass
class RankedTemplate:
    template: PretextTemplate
    score: int
    rationale: list[str]


def rank_templates(session: Session, channel: Channel, facts: list[Fact]) -> list[RankedTemplate]:
    """Built-in templates for `channel`, best supported by the dossier first (stable order)."""
    by_type: dict[str, Fact] = {}
    for f in sorted(facts, key=lambda f: -f.confidence):
        by_type.setdefault(f.data_type, f)
    ranked = []
    for t in norman.list_pretexts(session, channel):
        if not t.builtin:
            continue
        why: list[str] = []
        for var in t.variables_json:
            for dt in VARIABLE_SUPPORT.get(var, ()):
                if dt in by_type:
                    why.append(f"{{{var}}} from {dt.replace('_', ' ')}: {by_type[dt].value}")
                    break
        title = t.title.lower()
        for theme, types in THEME_SUPPORT.items():
            if theme in title:
                hits = [dt for dt in types if dt in by_type]
                why += [f"'{theme}' theme fits {dt.replace('_', ' ')}" for dt in hits]
        ranked.append(RankedTemplate(t, len(why), why))
    return sorted(ranked, key=lambda r: (-r.score, r.template.id or 0))


def _values(target_name: str, org: str, facts: list[Fact]) -> dict[str, str]:
    by_type = {f.data_type: f.value for f in sorted(facts, key=lambda f: f.confidence)}
    return {
        "recipient_name": target_name,
        "org": org or "your organization",
        "vendor": by_type.get("vendor_relationship", "[vendor]"),
        "event": by_type.get("event_attendance", by_type.get("travel_pattern", "[event]")),
        "training_link": TRAINING_LINK,
        "persona_name": "[persona]",
        "persona_role": "[persona role]",
        "persona_org": "[persona org]",
    }


def _run(backend: AssistBackend, req: AssistRequest, record_refusal: Callable[[str], None]) -> str:
    """Draft, then hold the draft to the safety checks. A refused draft is audited (the reason,
    never the text) before the 422, so a model that keeps producing unsafe copy leaves a trail."""
    try:
        text = assert_benign(backend.draft(req))
        if req.task == "pretext_draft":
            try:
                training.assert_no_capture(text)
            except training.CredentialCaptureError as exc:
                raise AssistOutputRefused(f"draft refused: {exc}") from exc
    except AssistNotConfiguredError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except AssistModelUnavailable as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except AssistOutputRefused as exc:
        record_refusal(str(exc))
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return text


def _refusal_payload(backend: AssistBackend, task: str, reason: str) -> dict[str, object]:
    return {"task": task, "backend": backend.name, "model": backend.model, "reason": reason}


def build_target_request(
    session: Session, gate: GatePass, task: Task, channel: Channel
) -> tuple[AssistRequest, list[str]]:
    t = gate.target
    assert t.id is not None
    facts = facts_for(session, t.id)
    sources = sorted({f.citation for f in facts})
    if task == "osint_summary":
        return AssistRequest(task, t.name, t.org, channel.value, facts), sources
    ranked = rank_templates(session, channel, facts)
    if not ranked:
        raise HTTPException(status_code=422, detail=f"no_builtin_template_for_{channel.value}")
    best = ranked[0].template
    req = AssistRequest(
        task,
        t.name,
        t.org,
        channel.value,
        facts,
        template_title=best.title,
        template_body=best.body_template,
        values=_values(t.name, t.org, facts),
    )
    return req, [f"Built-in template: {best.title}", *sources]


def draft_for_target(
    session: Session, gate: GatePass, backend: AssistBackend, task: Task, channel: Channel
) -> AssistDraft:
    req, sources = build_target_request(session, gate, task, channel)

    def refused(reason: str) -> None:
        gate.audit(
            session,
            module=MODULE,
            action=REFUSED,
            payload=_refusal_payload(backend, task, reason),
        )
        session.commit()

    text = _run(backend, req, refused)
    sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    ev = gate.audit(
        session,
        module=MODULE,
        action=ACTION,
        payload={
            "task": task,
            "backend": backend.name,
            "model": backend.model,
            "model_called": backend.model_called,
            "draft_sha256": sha,
        },
    )
    session.commit()
    return AssistDraft(
        task=task,
        backend=backend.name,
        model_called=backend.model_called,
        subject=gate.target.name,
        text=text,
        sources=sources,
        label=LABEL,
        draft_sha256=sha,
        audit_event_id=ev.id,
    )


def report_lines(session: Session, engagement_id: int) -> list[str]:
    lines: list[str] = []
    campaigns = norman.list_campaigns(session, engagement_id)
    if campaigns:
        stats = [norman.stats(session, c.id) for c in campaigns if c.id is not None]
        sent = sum(s.sent for s in stats)
        clicked = sum(s.clicked for s in stats)
        reported = sum(s.reported for s in stats)
        lines.append(
            f"{len(campaigns)} simulated campaign(s): {sent} sent, {clicked} clicked "
            f"(training page), {reported} reported."
        )
    runs = [killchain.to_run_read(session, r) for r in killchain.list_runs(session, engagement_id)]
    if runs:
        emulated = sum(1 for r in runs for s in r.stages if s.executed)
        caught = sum(1 for r in runs for s in r.stages if s.executed and s.caught_by)
        lines.append(
            f"{len(runs)} emulated identity chain run(s): {caught}/{emulated} stages detected."
        )
    m_runs = mirage.list_runs(session, engagement_id)
    if m_runs:
        latest = m_runs[0]
        lines.append(
            f"AI-agent harness (Mirage): {latest.bypassed} of {latest.held + latest.bypassed} "
            "probes bypassed the bundled agent's guardrails."
        )
    refusals = [
        e for e in commission.audit_log(session, engagement_id) if e.action == "gate.refused"
    ]
    lines.append(f"{len(refusals)} action(s) refused by the authorization gate, all audited.")
    return lines


def report_synthesis(
    session: Session, actor: User, engagement_id: int, backend: AssistBackend
) -> AssistDraft:
    e = commission.get_engagement(session, engagement_id)
    req = AssistRequest(
        "report_synthesis", e.name, e.client_name, lines=report_lines(session, engagement_id)
    )

    def refused(reason: str) -> None:
        audit.record(
            session,
            engagement_id=engagement_id,
            actor_id=actor.id,
            module=MODULE,
            action=REFUSED,
            payload=_refusal_payload(backend, "report_synthesis", reason),
        )
        session.commit()

    text = _run(backend, req, refused)
    sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    ev = audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action=ACTION,
        payload={
            "task": "report_synthesis",
            "backend": backend.name,
            "model": backend.model,
            "model_called": backend.model_called,
            "draft_sha256": sha,
        },
    )
    session.commit()
    return AssistDraft(
        task="report_synthesis",
        backend=backend.name,
        model_called=backend.model_called,
        subject=e.name,
        text=text,
        sources=["Engagement records (campaigns, chain runs, Mirage runs, audit log)"],
        label=LABEL,
        draft_sha256=sha,
        audit_event_id=ev.id,
    )
