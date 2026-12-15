"""The Sniper (M9 feature B): single-target precision mode over the existing modules.

The operator picks one commissioned subject. The Sniper fuses everything Jackal already holds about
that subject — the Approach dossier, simulation events, emulated chain runs and gate refusals —
into one timeline. It then proposes a tailored multi-channel plan built from the benign built-in
pretexts. It sends nothing and launches nothing; a campaign still goes through Norman and the gate.

Building a plan is operational (it is pretext planning against a person), so it is gated on
`osint` and audited. On top of the commission check, the subject must be **provably fictional**
(M9 invariant 5). The target must be a person whose contact points are all on reserved
documentation domains (RFC 2606 / RFC 6761: `.example`, `.test`, `.invalid`, `.localhost`,
`example.com|net|org`), with at least one present. Anything else is refused and audited — there is
no override.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime

from sqlmodel import Session

from app.middleware.gate import GatePass, RefusalReason, evaluate, refuse
from app.models.engagement import Target
from app.models.enums import Channel, TargetKind
from app.modules.approach import service as approach
from app.modules.approach.scoring import category_of
from app.modules.assist import service as assist
from app.modules.assist.backends import AssistBackend, AssistRequest
from app.modules.commission import service as commission
from app.modules.killchain import service as killchain
from app.modules.norman import service as norman
from app.modules.sniper.schemas import (
    Hook,
    PlanStep,
    SniperPlan,
    SniperSubject,
    TimelineEntry,
)

MODULE = "sniper"
ACTION = "sniper.plan"
CHANNEL = Channel.osint
PLAN_CHANNELS = (Channel.email, Channel.sms, Channel.voice)
HOOK_CATEGORIES = ("authority", "pretext", "social")

RESERVED_SUFFIXES = (".example", ".test", ".invalid", ".localhost")
RESERVED_DOMAINS = frozenset({"example.com", "example.net", "example.org"})
CONTACT_KEYS = ("email", "domain", "website", "url")
# Identifier extraction for the fiction gate: find every domain anywhere in the subject record —
# in an email, a URL (with or without scheme), or a bare hostname — not only in the contact-keyed
# fields. This closes the bypass where a real identity hid in a free-text attribute that contained
# no "@" (SECURITY_REVIEW §3). The final label must be alphabetic, so documentation IPs
# (203.0.113.0/24) and tokens like "v1.2" are not treated as domains.
_EMAIL_DOMAIN = re.compile(r"[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")
# Host after a "//" (any scheme). Written without the three-character scheme separator so this
# default-path file holds no network-URL literal (M9 no-network invariant).
_URL_HOST = re.compile(r"/{2}([A-Za-z0-9.\-]+)")
_BARE_HOST = re.compile(r"\b([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,})\b")

SAFETY = {
    Channel.email: "Link resolves to the static training page; no form, no capture.",
    Channel.sms: "Link resolves to the static training page; no reply is collected.",
    Channel.voice: "Practice script only: no call is placed and no audio is produced.",
}


# --- fictional-only ---------------------------------------------------------------


def is_reserved_domain(domain: str) -> bool:
    d = domain.lower()
    return (
        d in RESERVED_DOMAINS
        or d.endswith(RESERVED_SUFFIXES)
        or d.lstrip(".") in {s.lstrip(".") for s in RESERVED_SUFFIXES}
    )


def contact_points(session: Session, target: Target) -> list[str]:
    """The reserved contact identifiers shown as the fictional basis (display only)."""
    attrs = target.attributes_json or {}
    points = [str(attrs[k]) for k in CONTACT_KEYS if attrs.get(k)]
    points += [str(v) for k, v in attrs.items() if k not in CONTACT_KEYS and "@" in str(v)]
    assert target.id is not None
    points += [
        i.value
        for i in approach.dossier(session, target.id).items
        if i.data_type == "email_address"
    ]
    return sorted(set(points))


def _domains_in(text: str) -> set[str]:
    s = str(text)
    found = set(_EMAIL_DOMAIN.findall(s)) | set(_URL_HOST.findall(s))
    # Remove emails and scheme-URLs, then scan the remainder for bare hostnames — so an email's
    # dotted local part (e.g. "m.vasseur" in "m.vasseur@...") is never mistaken for a domain.
    stripped = _URL_HOST.sub(" ", _EMAIL_DOMAIN.sub(" ", s))
    found |= set(_BARE_HOST.findall(stripped))
    return {d.lower().rstrip(".") for d in found}


def record_domains(session: Session, target: Target) -> set[str]:
    """Every domain found anywhere in the subject record — all attribute values and all collected
    dossier values (not citations, which are provenance, not the subject's identifiers)."""
    domains: set[str] = set()
    for v in (target.attributes_json or {}).values():
        domains |= _domains_in(v)
    assert target.id is not None
    for item in approach.dossier(session, target.id).items:
        domains |= _domains_in(item.value)
    return domains


def fictional_check(session: Session, target: Target) -> tuple[list[str], str | None]:
    """(reserved contact points, refusal message or None).

    Fiction is proven over the WHOLE record: every domain found in any attribute or dossier value
    must be a reserved documentation domain, and at least one reserved contact point must exist.
    """
    if target.kind != TargetKind.person:
        return [], f"Sniper mode plans against one person; '{target.name}' is a {target.kind.value}"
    real = sorted(d for d in record_domains(session, target) if not is_reserved_domain(d))
    if real:
        return [], (
            f"'{target.name}' has identifier(s) outside reserved documentation domains "
            f"({', '.join(real[:5])}); Sniper mode targets fictional subjects only"
        )
    points = contact_points(session, target)
    if not points:
        return [], (
            f"'{target.name}' has no contact point on a reserved documentation domain, so it "
            "cannot be shown to be fictional"
        )
    return points, None


def ensure_fictional(session: Session, gate: GatePass) -> list[str]:
    points, problem = fictional_check(session, gate.target)
    if problem is not None:
        reason = (
            RefusalReason.unsupported_target
            if gate.target.kind != TargetKind.person
            else RefusalReason.non_fictional_target
        )
        raise refuse(
            session,
            gate.target,
            channel=CHANNEL,
            actor=gate.actor,
            module=MODULE,
            action=ACTION,
            reason=reason,
            message=problem,
        )
    return points


# --- the fused timeline -----------------------------------------------------------------


def timeline(session: Session, target: Target) -> list[TimelineEntry]:
    assert target.id is not None
    out = [
        TimelineEntry(
            at=i.collected_at,
            kind="osint",
            title=f"{i.data_type.replace('_', ' ')}: {i.value}",
            detail=f"{i.source} · {i.citation}",
        )
        for i in approach.dossier(session, target.id).items
    ]
    for c in norman.list_campaigns(session, target.engagement_id):
        assert c.id is not None
        ref = f"target:{target.id}"
        for ev in norman.recipient_events(session, c.id, ref):
            out.append(
                TimelineEntry(
                    at=ev.created_at,
                    kind="campaign",
                    title=f"{c.name}: {ev.event_type.value}",
                    detail=f"Simulated {c.channel.value} campaign #{c.id}",
                )
            )
    for run in killchain.list_runs(session, target.engagement_id):
        if run.target_id != target.id:
            continue
        r = killchain.to_run_read(session, run)
        executed = [s for s in r.stages if s.executed]
        caught = [s for s in executed if s.caught_by]
        out.append(
            TimelineEntry(
                at=run.created_at,
                kind="chain",
                title=f"Emulated chain: {r.chain_name}",
                detail=f"{len(caught)}/{len(executed)} emulated stage(s) detected",
            )
        )
    for e in commission.audit_log(session, target.engagement_id):
        if e.action == "gate.refused" and e.payload.get("target_id") == target.id:
            out.append(
                TimelineEntry(
                    at=e.created_at,
                    kind="refusal",
                    title=f"Refused: {e.payload.get('requested_action')}",
                    detail=f"{e.payload.get('reason')} ({e.payload.get('channel')})",
                )
            )
    return sorted(out, key=lambda t: (t.at, t.kind, t.title))


# --- the plan -------------------------------------------------------------------------


def _hooks(session: Session, target_id: int) -> list[Hook]:
    items = approach.dossier(session, target_id).items
    return [
        Hook(
            category=category_of(i.data_type),
            data_type=i.data_type,
            value=i.value,
            confidence=i.confidence,
            citation=i.citation,
        )
        for i in sorted(items, key=lambda i: -i.confidence)
        if category_of(i.data_type) in HOOK_CATEGORIES
    ]


def _has_contact(session: Session, target: Target, channel: Channel) -> bool:
    assert target.id is not None
    types = {i.data_type for i in approach.dossier(session, target.id).items}
    if channel == Channel.email:
        return bool((target.attributes_json or {}).get("email")) or "email_address" in types
    return "phone_number" in types


def _steps(session: Session, target: Target, now: datetime) -> list[PlanStep]:
    assert target.id is not None
    facts = assist.facts_for(session, target.id)
    steps = []
    for order, ch in enumerate(PLAN_CHANNELS, start=1):
        decision = evaluate(session, target, ch, now)
        ranked = assist.rank_templates(session, ch, facts)
        best = ranked[0] if ranked else None
        steps.append(
            PlanStep(
                order=order,
                channel=ch.value,
                authorized=decision.allowed,
                refusal_reason=decision.reason.value if decision.reason else None,
                contact_point=_has_contact(session, target, ch),
                pretext_id=best.template.id if best else None,
                pretext_title=best.template.title if best else "",
                mitre=list(best.template.mitre_mapping_json) if best else [],
                rationale=best.rationale if best else [],
                awareness_note=best.template.awareness_note if best else "",
                safety=SAFETY[ch],
            )
        )
    return steps


def build_plan(session: Session, gate: GatePass, backend: AssistBackend) -> SniperPlan:
    points = ensure_fictional(session, gate)
    t = gate.target
    assert t.id is not None
    attrs = t.attributes_json or {}
    facts = assist.facts_for(session, t.id)
    summary = assist.assert_benign(
        backend.draft(AssistRequest("osint_summary", t.name, t.org, "osint", facts))
    )
    plan = SniperPlan(
        subject=SniperSubject(
            target_id=t.id,
            name=t.name,
            org=t.org,
            title=str(attrs.get("title", "")),
            department=str(attrs.get("department", "")),
            fictional_basis=points,
        ),
        timeline=timeline(session, t),
        hooks=_hooks(session, t.id),
        steps=_steps(session, t, gate.now),
        summary=summary,
        assist_backend=backend.name,
        model_called=backend.model_called,
        plan_sha256="",
        generated_at=gate.now,
    )
    body = plan.model_dump(mode="json", exclude={"plan_sha256", "audit_event_id"})
    plan.plan_sha256 = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    ev = gate.audit(
        session,
        module=MODULE,
        action=ACTION,
        payload={
            "plan_sha256": plan.plan_sha256,
            "channels_authorized": [s.channel for s in plan.steps if s.authorized],
            "timeline_entries": len(plan.timeline),
            "assist_backend": backend.name,
        },
    )
    session.commit()
    plan.audit_event_id = ev.id
    return plan
