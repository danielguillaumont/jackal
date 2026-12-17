"""Norman: campaign assembly and benign phishing/vishing simulation (CLAUDE.md §2.1, §4 M4).

The simulation only ever records which stage a recipient reached (sent / opened / clicked /
reported / trained). A "click" resolves to the static training page in `training.py`; there is no
route that accepts a submitted secret. Vishing is a branching script stepped through for practice
— no call is placed and no audio is produced.
"""

from __future__ import annotations

import json
import secrets
from collections.abc import Callable
from datetime import datetime

from fastapi import HTTPException, status
from sqlmodel import Session, col, select

from app.core import audit, shred
from app.core.clock import utcnow
from app.core.config import get_settings
from app.middleware.gate import GatePass, authorize
from app.models.campaign import (
    Campaign,
    CampaignStatus,
    PretextTemplate,
    SimEvent,
    SimEventType,
)
from app.models.engagement import Target
from app.models.enums import Channel, TargetKind
from app.models.user import User
from app.modules.commission import service as commission
from app.modules.legend import service as legend
from app.modules.norman import training
from app.modules.norman.schemas import (
    AdvanceRequest,
    CampaignCreate,
    CampaignRead,
    Ioc,
    IocPanel,
    LandingPage,
    LaunchResult,
    PretextRead,
    RecipientState,
    RenderedPretext,
    SimStats,
    VishingNode,
    VishingScript,
    VishingStepResult,
)

MODULE = "norman"

# The stage a recipient must already have reached before a given event is valid.
_PRECEDES: dict[SimEventType, SimEventType | None] = {
    SimEventType.sent: None,
    SimEventType.opened: SimEventType.sent,
    SimEventType.clicked: SimEventType.opened,
    SimEventType.reported: SimEventType.opened,
    SimEventType.trained: SimEventType.clicked,
}


def _conflict(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=detail)


# --- pretext templates -----------------------------------------------------


def to_pretext_read(p: PretextTemplate) -> PretextRead:
    assert p.id is not None
    return PretextRead(
        id=p.id,
        channel=p.channel,
        title=p.title,
        body_template=p.body_template,
        variables=p.variables_json,
        mitre_mapping=p.mitre_mapping_json,
        awareness_note=p.awareness_note,
        builtin=p.builtin,
    )


def list_pretexts(session: Session, channel: Channel | None = None) -> list[PretextTemplate]:
    stmt = select(PretextTemplate).order_by(col(PretextTemplate.id))
    if channel is not None:
        stmt = stmt.where(PretextTemplate.channel == channel)
    return list(session.exec(stmt).all())


def get_pretext(session: Session, pretext_id: int) -> PretextTemplate:
    p = session.get(PretextTemplate, pretext_id)
    if p is None:
        raise HTTPException(status_code=404, detail="pretext_not_found")
    return p


def seed_builtin_pretexts(session: Session) -> int:
    """Load bundled templates and vishing scripts from fixtures if not already present."""
    path = get_settings().fixtures_dir / "pretext_templates.json"
    if not path.exists():
        return 0
    data = json.loads(path.read_text(encoding="utf-8"))
    scripts: dict[str, dict] = data.get("vishing_scripts", {})
    existing = {p.title for p in list_pretexts(session)}
    created = 0
    for t in data.get("templates", []):
        if t["title"] in existing:
            continue
        session.add(
            PretextTemplate(
                channel=Channel(t["channel"]),
                title=t["title"],
                body_template=t["body_template"],
                variables_json=t.get("variables", []),
                mitre_mapping_json=t.get("mitre_mapping", []),
                awareness_note=t.get("awareness_note", ""),
                vishing_script_json=scripts.get(t["title"], {}),
                builtin=t.get("builtin", True),
            )
        )
        created += 1
    session.commit()
    return created


# --- campaigns -------------------------------------------------------------


def _recipients(campaign: Campaign, events: list[SimEvent]) -> list[RecipientState]:
    by_ref: dict[str, list[SimEventType]] = {}
    for r in campaign.recipients_json:
        by_ref.setdefault(r["ref"], [])
    for e in events:
        by_ref.setdefault(e.recipient_ref, []).append(e.event_type)
    ref_to_target = {r["ref"]: r.get("target_id") for r in campaign.recipients_json}
    return [
        RecipientState(recipient_ref=ref, target_id=ref_to_target.get(ref), stages=stages)
        for ref, stages in by_ref.items()
    ]


def _events(session: Session, campaign_id: int) -> list[SimEvent]:
    return list(
        session.exec(
            select(SimEvent).where(SimEvent.campaign_id == campaign_id).order_by(col(SimEvent.id))
        ).all()
    )


def to_campaign_read(session: Session, c: Campaign) -> CampaignRead:
    assert c.id is not None
    return CampaignRead(
        id=c.id,
        engagement_id=c.engagement_id,
        name=c.name,
        channel=c.channel,
        pretext_id=c.pretext_id,
        persona_id=c.persona_id,
        status=c.status,
        mitre_techniques=c.mitre_techniques_json,
        recipients=_recipients(c, _events(session, c.id)),
        has_vishing_script=bool(c.vishing_script_json),
        landing_token=c.landing_token,
        created_at=c.created_at,
        launched_at=c.launched_at,
    )


def recipient_events(session: Session, campaign_id: int, recipient_ref: str) -> list[SimEvent]:
    """One recipient's simulation events in a campaign, oldest first."""
    return [e for e in _events(session, campaign_id) if e.recipient_ref == recipient_ref]


def get_campaign(session: Session, campaign_id: int) -> Campaign:
    c = session.get(Campaign, campaign_id)
    if c is None:
        raise HTTPException(status_code=404, detail="campaign_not_found")
    return c


def list_campaigns(session: Session, engagement_id: int) -> list[Campaign]:
    commission.get_engagement(session, engagement_id)
    return list(
        session.exec(
            select(Campaign)
            .where(Campaign.engagement_id == engagement_id)
            .order_by(col(Campaign.id))
        ).all()
    )


def assemble_campaign(
    session: Session, actor: User, engagement_id: int, data: CampaignCreate
) -> Campaign:
    commission.get_engagement(session, engagement_id)
    if data.channel == Channel.ai_agent:
        # `ai_agent` authorizes the Mirage harness; it is not a message-delivery channel.
        raise HTTPException(status_code=422, detail="not_a_delivery_channel")
    pretext = get_pretext(session, data.pretext_id)
    if pretext.channel != data.channel:
        raise HTTPException(status_code=422, detail="pretext_channel_mismatch")

    if data.persona_id is not None:
        persona = legend.ensure_active_for_campaign(session, data.persona_id)
        if persona.engagement_id != engagement_id:
            raise HTTPException(status_code=422, detail="persona_in_different_engagement")

    recipients = []
    for tid in data.recipient_target_ids:
        target = session.get(Target, tid)
        if target is None or target.engagement_id != engagement_id:
            raise HTTPException(status_code=422, detail=f"target_{tid}_not_in_engagement")
        if target.kind == TargetKind.ai_agent:
            raise HTTPException(status_code=422, detail=f"target_{tid}_is_an_ai_agent")
        recipients.append({"ref": f"target:{tid}", "target_id": tid, "name": target.name})

    script = dict(pretext.vishing_script_json) if data.channel == Channel.voice else {}
    c = Campaign(
        engagement_id=engagement_id,
        name=data.name,
        channel=data.channel,
        pretext_id=pretext.id,
        persona_id=data.persona_id,
        mitre_techniques_json=list(pretext.mitre_mapping_json),
        recipients_json=recipients,
        vishing_script_json=script,
        landing_token=secrets.token_urlsafe(8),
    )
    session.add(c)
    session.flush()
    audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="campaign.assembled",
        payload={
            "campaign_id": c.id,
            "channel": c.channel.value,
            "pretext_id": pretext.id,
            "persona_id": c.persona_id,
            "recipients": len(recipients),
            "techniques": c.mitre_techniques_json,
        },
    )
    session.commit()
    session.refresh(c)
    return c


# --- rendering (benign; proves no capture) ---------------------------------


def _persona_vars(session: Session, c: Campaign) -> dict[str, str]:
    if c.persona_id is None:
        return {"persona_name": "A. Operator", "persona_role": "", "persona_org": ""}
    p = legend.get_persona(session, c.persona_id)
    return {"persona_name": p.name, "persona_role": p.cover_role, "persona_org": p.cover_org}


def training_url(c: Campaign) -> str:
    return f"/api/norman/training/{c.landing_token}"


def render_pretext(
    session: Session, campaign_id: int, recipient_target_id: int | None
) -> RenderedPretext:
    c = get_campaign(session, campaign_id)
    pretext = get_pretext(session, c.pretext_id) if c.pretext_id else None
    if pretext is None:
        raise HTTPException(status_code=409, detail="campaign_has_no_pretext")

    recipient_name = "Recipient"
    org = ""
    if recipient_target_id is not None:
        t = session.get(Target, recipient_target_id)
        if t is not None:
            recipient_name, org = t.name, t.org
    elif c.recipients_json:
        recipient_name = c.recipients_json[0].get("name", "Recipient")

    values = {
        "recipient_name": recipient_name,
        "org": org or "your organization",
        "vendor": "Lattice Pay",
        "event": "Port Ardent summit",
        "training_link": training_url(c),
        **_persona_vars(session, c),
    }
    body = pretext.body_template
    for key, val in values.items():
        body = body.replace("{" + key + "}", str(val))

    # Belt and braces: the rendered artifact must not itself be a capture form or run script.
    training.assert_inert(body)
    return RenderedPretext(
        subject=pretext.title,
        body=body,
        training_url=training_url(c),
        mitre_mapping=pretext.mitre_mapping_json,
    )


def landing_page(session: Session, token: str) -> LandingPage:
    c = session.exec(select(Campaign).where(Campaign.landing_token == token)).first()
    if c is None or c.id is None:
        raise HTTPException(status_code=404, detail="landing_not_found")
    pretext = get_pretext(session, c.pretext_id) if c.pretext_id else None
    lesson = (
        pretext.awareness_note
        if pretext and pretext.awareness_note
        else "This was a simulated phishing exercise. No credentials were requested or collected."
    )
    return LandingPage(
        campaign_id=c.id,
        headline="You reached a Jackal training page",
        lesson=lesson,
        techniques=c.mitre_techniques_json,
    )


CLICKFIX = "T1204.004"

# Specialised awareness landings, most specific first. Each is chosen when its trigger techniques
# are all present in the campaign. Every one is static and inert (`training.assert_inert`): no
# input, no form, no script, no capture endpoint — CLAUDE.md §2.1.
AWARENESS_PAGES: list[tuple[frozenset[str], Callable[[str, list[str]], str]]] = [
    (frozenset({CLICKFIX}), training.render_clickfix_html),
    (frozenset({"T1557"}), training.render_aitm_html),  # adversary-in-the-middle
    (frozenset({"T1528"}), training.render_consent_html),  # OAuth illicit consent
    (frozenset({"T1566.002", "T1078.004"}), training.render_quishing_html),  # scan-to-confirm QR
]


def select_awareness_renderer(
    techniques: list[str],
) -> Callable[[str, list[str]], str] | None:
    """The specialised landing for a campaign's techniques, or None for the generic page."""
    present = set(techniques)
    for triggers, render in AWARENESS_PAGES:
        if triggers <= present:
            return render
    return None


def landing_html(session: Session, token: str) -> str:
    page = landing_page(session, token)
    render = select_awareness_renderer(page.techniques)
    if render is not None:
        return render(page.lesson, page.techniques)
    return training.render_training_html(page.headline, page.lesson, page.techniques)


# --- simulation engine -----------------------------------------------------


def launch_gated(
    session: Session,
    campaign_id: int,
    actor: User,
    now: datetime,
    occurred_at: datetime | None = None,
) -> LaunchResult:
    """Gate every recipient target on the campaign's channel, then launch.

    Any single refusal aborts the launch (and is audited by the gate); nothing is sent.
    """
    c = get_campaign(session, campaign_id)
    passes: dict[str, GatePass] = {}
    for tid in recipient_target_ids(c):
        passes[f"target:{tid}"] = authorize(
            session,
            target_id=tid,
            channel=c.channel,
            actor=actor,
            module=MODULE,
            action="campaign.launch",
            now=now,
        )
    return launch(session, passes, campaign_id, actor, occurred_at)


def launch(
    session: Session,
    gate_passes: dict[str, GatePass],
    campaign_id: int,
    actor: User,
    occurred_at: datetime | None = None,
) -> LaunchResult:
    """Mark the campaign active and emit a `sent` event per recipient. Each recipient was gated.

    `occurred_at` (service-only, used by the demo seed) backdates the simulated events so seeded
    history has realistic timings; the audit chain always records the real time.
    """
    when = occurred_at or utcnow()
    c = get_campaign(session, campaign_id)
    if c.status != CampaignStatus.draft:
        raise _conflict("campaign_not_draft")
    if not c.recipients_json:
        raise _conflict("campaign_has_no_recipients")

    for r in c.recipients_json:
        session.add(
            SimEvent(
                campaign_id=campaign_id,
                recipient_ref=r["ref"],
                event_type=SimEventType.sent,
                created_at=when,
            )
        )
    c.status = CampaignStatus.active
    c.launched_at = when
    session.add(c)
    session.flush()

    # Audit under one of the recipient gate passes (same engagement/commission).
    any_pass = next(iter(gate_passes.values()))
    ev = any_pass.audit(
        session,
        module=MODULE,
        action="campaign.launched",
        payload={"campaign_id": campaign_id, "sent": len(c.recipients_json)},
    )
    session.commit()
    assert ev.id is not None
    return LaunchResult(
        campaign_id=campaign_id, status=c.status, sent=len(c.recipients_json), audit_event_id=ev.id
    )


def advance(
    session: Session,
    actor: User,
    campaign_id: int,
    req: AdvanceRequest,
    occurred_at: datetime | None = None,
) -> CampaignRead:
    """Record a benign stage transition (opened/clicked/reported/trained) for a recipient."""
    c = get_campaign(session, campaign_id)
    if c.status != CampaignStatus.active:
        raise _conflict("campaign_not_active")
    refs = {r["ref"] for r in c.recipients_json}
    if req.recipient_ref not in refs:
        raise HTTPException(status_code=422, detail="unknown_recipient")

    reached = {
        e.event_type for e in _events(session, campaign_id) if e.recipient_ref == req.recipient_ref
    }
    required = _PRECEDES[req.event_type]
    if required is not None and required not in reached:
        raise _conflict(f"recipient_has_not_reached_{required.value}")
    if req.event_type in reached:
        raise _conflict("event_already_recorded")

    session.add(
        SimEvent(
            campaign_id=campaign_id,
            recipient_ref=req.recipient_ref,
            event_type=req.event_type,
            created_at=occurred_at or utcnow(),
        )
    )
    audit.record(
        session,
        engagement_id=c.engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action=f"sim.{req.event_type.value}",
        payload={
            "campaign_id": campaign_id,
            "recipient_ref": shred.protect(session, c.engagement_id, req.recipient_ref),
        },
    )
    session.commit()
    session.refresh(c)
    return to_campaign_read(session, c)


def stats(session: Session, campaign_id: int) -> SimStats:
    c = get_campaign(session, campaign_id)
    events = _events(session, campaign_id)
    counts = {t: 0 for t in SimEventType}
    for e in events:
        counts[e.event_type] += 1
    recipients = len(c.recipients_json)
    sent = counts[SimEventType.sent] or recipients
    return SimStats(
        recipients=recipients,
        sent=counts[SimEventType.sent],
        opened=counts[SimEventType.opened],
        clicked=counts[SimEventType.clicked],
        reported=counts[SimEventType.reported],
        trained=counts[SimEventType.trained],
        click_rate=round(counts[SimEventType.clicked] / sent, 3) if sent else 0.0,
        report_rate=round(counts[SimEventType.reported] / sent, 3) if sent else 0.0,
    )


# --- vishing (practice only) -----------------------------------------------


def _script(c: Campaign) -> VishingScript:
    if not c.vishing_script_json:
        raise HTTPException(status_code=404, detail="no_vishing_script")
    return VishingScript(**c.vishing_script_json)


def vishing_step(session: Session, campaign_id: int, node_id: str | None) -> VishingStepResult:
    """Return a node of the practice script. No call is placed and no audio is produced."""
    c = get_campaign(session, campaign_id)
    script = _script(c)
    nid = node_id or script.start
    node: VishingNode | None = script.nodes.get(nid)
    if node is None:
        raise HTTPException(status_code=404, detail="unknown_script_node")
    return VishingStepResult(node_id=nid, node=node, is_terminal=node.terminal is not None)


# --- "your own IOCs" (feeds Bianca, M5) ------------------------------------


def ioc_panel(session: Session, campaign_id: int) -> IocPanel:
    c = get_campaign(session, campaign_id)
    iocs: list[Ioc] = []
    persona_org = ""
    if c.persona_id is not None:
        p = legend.get_persona(session, c.persona_id)
        persona_org = p.cover_org
        for acct in p.accounts_json:
            if acct.get("handle") and acct["handle"] != "[scrubbed]":
                iocs.append(Ioc(type="sender", value=str(acct["handle"]), note=f"persona {p.name}"))
    iocs.append(
        Ioc(
            type="url",
            value=training_url(c),
            note="Simulated link recipients would click (resolves to training).",
        )
    )
    if persona_org:
        iocs.append(
            Ioc(type="display_name", value=persona_org, note="Lookalike sender org in the pretext.")
        )
    telemetry = {
        Channel.email: [
            "Mail gateway: inbound message with an external link and a lookalike display name",
            "Proxy/DNS: click-through to the simulated landing host",
        ],
        Channel.sms: ["SMS gateway log of a link sent to a staff mobile number"],
        Channel.voice: ["Telephony/CTI log of an inbound supplier call to finance"],
        Channel.web: ["Web proxy request to the simulated landing host"],
        Channel.osint: ["No telemetry — passive collection"],
    }[c.channel]
    return IocPanel(
        campaign_id=campaign_id,
        techniques=c.mitre_techniques_json,
        iocs=iocs,
        telemetry_hints=telemetry,
    )


def recipient_target_ids(c: Campaign) -> list[int]:
    return [r["target_id"] for r in c.recipients_json if r.get("target_id") is not None]
