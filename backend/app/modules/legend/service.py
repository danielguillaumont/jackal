"""The Legend: lifecycle for invented operator personas.

Personas are created by the operator from a closed input shape — there is no code path that
imports, ingests, or references a real person (CLAUDE.md §2.3). Creation, pairing, linting and
retirement are all audited. Retirement scrubs controlled-account references ("go to ground").
"""

from __future__ import annotations

from datetime import datetime

from fastapi import HTTPException, status
from sqlmodel import Session, col, select

from app.core import audit
from app.models.persona import Persona, PersonaStatus
from app.models.user import User
from app.modules.commission import service as commission
from app.modules.legend import linter
from app.modules.legend.schemas import (
    ControlledAccount,
    LintResult,
    PairRequest,
    PersonaCreate,
    PersonaRead,
    VoiceTone,
    WritingStyle,
)

MODULE = "legend"


class FictionalAttestationError(HTTPException):
    def __init__(self) -> None:
        super().__init__(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "reason": "fictional_attestation_required",
                "message": (
                    "A persona must be attested as invented. Jackal builds fictional legends only "
                    "and never impersonates a real individual."
                ),
            },
        )


def _not_found() -> HTTPException:
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="persona_not_found")


def to_read(p: Persona) -> PersonaRead:
    assert p.id is not None
    return PersonaRead(
        id=p.id,
        engagement_id=p.engagement_id,
        name=p.name,
        cover_role=p.cover_role,
        cover_org=p.cover_org,
        backstory=p.backstory,
        facts=dict(p.facts_json),
        writing_style=WritingStyle(**p.writing_style_json),
        voice_tone=VoiceTone(**p.voice_tone_json),
        accounts=[ControlledAccount(**a) for a in p.accounts_json],
        status=p.status,
        paired_persona_id=p.paired_persona_id,
        pair_role=p.pair_role,
        created_at=p.created_at,
        retired_at=p.retired_at,
    )


def get_persona(session: Session, persona_id: int) -> Persona:
    p = session.get(Persona, persona_id)
    if p is None:
        raise _not_found()
    return p


def list_personas(session: Session, engagement_id: int) -> list[Persona]:
    commission.get_engagement(session, engagement_id)
    return list(
        session.exec(
            select(Persona).where(Persona.engagement_id == engagement_id).order_by(col(Persona.id))
        ).all()
    )


def create_persona(
    session: Session, actor: User, engagement_id: int, data: PersonaCreate
) -> Persona:
    commission.get_engagement(session, engagement_id)
    if not data.fictional_attestation:
        raise FictionalAttestationError()
    p = Persona(
        engagement_id=engagement_id,
        name=data.name,
        cover_role=data.cover_role,
        cover_org=data.cover_org,
        backstory=data.backstory,
        facts_json=data.facts,
        writing_style_json=data.writing_style.model_dump(),
        voice_tone_json=data.voice_tone.model_dump(),
        accounts_json=[a.model_dump() for a in data.accounts],
    )
    session.add(p)
    session.flush()
    audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="persona.created",
        payload={
            "persona_id": p.id,
            "name": p.name,
            "fictional": True,
            "accounts": len(p.accounts_json),
        },
    )
    session.commit()
    session.refresh(p)
    return p


def pair_personas(session: Session, actor: User, persona_id: int, req: PairRequest) -> Persona:
    """Link two personas as a 'good cop / bad cop' pair. Both must be active and co-engagement."""
    a = get_persona(session, persona_id)
    b = get_persona(session, req.partner_id)
    if a.id == b.id:
        raise HTTPException(status_code=422, detail="cannot_pair_persona_with_itself")
    if a.engagement_id != b.engagement_id:
        raise HTTPException(status_code=422, detail="personas_in_different_engagements")
    if PersonaStatus.retired in {a.status, b.status}:
        raise HTTPException(status_code=409, detail="cannot_pair_retired_persona")
    counterpart = "bad_cop" if req.role == "good_cop" else "good_cop"
    a.paired_persona_id, a.pair_role = b.id, req.role
    b.paired_persona_id, b.pair_role = a.id, counterpart
    session.add(a)
    session.add(b)
    audit.record(
        session,
        engagement_id=a.engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="persona.paired",
        payload={"persona_id": a.id, "partner_id": b.id, "role": req.role},
    )
    session.commit()
    session.refresh(a)
    return a


def retire_persona(session: Session, actor: User, persona_id: int, now: datetime) -> Persona:
    """ "Go to ground": retire the persona and scrub controlled-account references."""
    p = get_persona(session, persona_id)
    if p.status == PersonaStatus.retired:
        raise HTTPException(status_code=409, detail="persona_already_retired")
    scrubbed = len(p.accounts_json)
    p.accounts_json = [{**a, "handle": "[scrubbed]", "status": "retired"} for a in p.accounts_json]
    p.status = PersonaStatus.retired
    p.retired_at = now
    # Detach from a paired partner.
    if p.paired_persona_id is not None:
        partner = session.get(Persona, p.paired_persona_id)
        if partner is not None and partner.paired_persona_id == p.id:
            partner.paired_persona_id = None
            partner.pair_role = None
            session.add(partner)
    p.paired_persona_id = None
    p.pair_role = None
    session.add(p)
    audit.record(
        session,
        engagement_id=p.engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="persona.retired",
        payload={"persona_id": p.id, "accounts_scrubbed": scrubbed},
    )
    session.commit()
    session.refresh(p)
    return p


def lint_message(session: Session, actor: User, persona_id: int, message: str) -> LintResult:
    p = get_persona(session, persona_id)
    read = to_read(p)
    checker = linter.RuleBasedChecker()
    issues = checker.check(read, message)
    audit.record(
        session,
        engagement_id=p.engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="persona.linted",
        payload={"persona_id": p.id, "issues": len(issues), "checker": checker.name},
    )
    session.commit()
    return LintResult(
        persona_id=persona_id,
        checker=checker.name,
        consistent=not any(i.severity == "error" for i in issues),
        issues=issues,
    )


def ensure_active_for_campaign(session: Session, persona_id: int) -> Persona:
    """Used by Norman (M4): a retired persona cannot be attached to a new campaign."""
    p = get_persona(session, persona_id)
    if p.status == PersonaStatus.retired:
        raise HTTPException(
            status_code=409,
            detail={
                "reason": "persona_retired",
                "message": "Retired personas cannot run campaigns.",
            },
        )
    return p
