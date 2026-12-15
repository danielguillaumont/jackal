"""The Legend — persona lifecycle routes.

Personas are an internal operator artifact (invented identities), not an action taken against a
target, so these routes are RBAC-gated (writer) and audited but do not pass through the target
authorization gate.
"""

from datetime import datetime

from fastapi import APIRouter, Depends
from sqlmodel import Session

from app.core import access
from app.core.clock import get_now
from app.core.db import get_session
from app.core.rbac import get_current_user, writer
from app.models.user import User
from app.modules.legend import service
from app.modules.legend.schemas import (
    LintRequest,
    LintResult,
    PairRequest,
    PersonaCreate,
    PersonaRead,
)

router = APIRouter(tags=["legend"])


@router.get("/engagements/{engagement_id}/personas", response_model=list[PersonaRead])
def list_personas(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> list[PersonaRead]:
    return [service.to_read(p) for p in service.list_personas(session, engagement_id)]


@router.post("/engagements/{engagement_id}/personas", response_model=PersonaRead, status_code=201)
def create_persona(
    body: PersonaCreate,
    user: User = Depends(writer),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> PersonaRead:
    return service.to_read(service.create_persona(session, user, engagement_id, body))


@router.get("/personas/{persona_id}", response_model=PersonaRead)
def get_persona(
    persona_id: int,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> PersonaRead:
    p = service.get_persona(session, persona_id)
    access.assert_member(session, user, p.engagement_id)
    return service.to_read(p)


@router.post("/personas/{persona_id}/pair", response_model=PersonaRead)
def pair_persona(
    persona_id: int,
    body: PairRequest,
    user: User = Depends(writer),
    session: Session = Depends(get_session),
) -> PersonaRead:
    access.assert_member(session, user, service.get_persona(session, persona_id).engagement_id)
    return service.to_read(service.pair_personas(session, user, persona_id, body))


@router.post("/personas/{persona_id}/retire", response_model=PersonaRead)
def retire_persona(
    persona_id: int,
    user: User = Depends(writer),
    session: Session = Depends(get_session),
    now: datetime = Depends(get_now),
) -> PersonaRead:
    access.assert_member(session, user, service.get_persona(session, persona_id).engagement_id)
    return service.to_read(service.retire_persona(session, user, persona_id, now))


@router.post("/personas/{persona_id}/lint", response_model=LintResult)
def lint_persona(
    persona_id: int,
    body: LintRequest,
    user: User = Depends(writer),
    session: Session = Depends(get_session),
) -> LintResult:
    """Check an operator-drafted message against this persona's own declared style profile."""
    access.assert_member(session, user, service.get_persona(session, persona_id).engagement_id)
    return service.lint_message(session, user, persona_id, body.message)
