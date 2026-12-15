"""The Winthrop Room — board tabletop exercise built from the engagement's own results."""

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlmodel import Session

from app.core import access
from app.core.db import get_session
from app.core.rbac import any_user, get_current_user
from app.models.user import User
from app.modules.tabletop import service

router = APIRouter(prefix="/tabletop", tags=["tabletop"])


class ScenarioSummary(BaseModel):
    id: str
    title: str
    summary: str
    injects: int


class StartRequest(BaseModel):
    scenario_id: str


@router.get("/scenarios", response_model=list[ScenarioSummary])
def list_scenarios(_: User = Depends(any_user)) -> list[ScenarioSummary]:
    return [
        ScenarioSummary(id=s.id, title=s.title, summary=s.summary, injects=len(s.injects))
        for s in service.scenarios().values()
    ]


@router.post(
    "/engagements/{engagement_id}/sessions", response_model=service.SessionRead, status_code=201
)
def start_session(
    body: StartRequest,
    user: User = Depends(get_current_user),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> service.SessionRead:
    return service.to_read(service.start(session, user, engagement_id, body.scenario_id))


@router.get("/engagements/{engagement_id}/sessions", response_model=list[service.SessionRead])
def list_sessions(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> list[service.SessionRead]:
    return [service.to_read(t) for t in service.list_for_engagement(session, engagement_id)]


@router.get("/sessions/{session_id}", response_model=service.SessionRead)
def get_session_read(
    session_id: int,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> service.SessionRead:
    t = service.get(session, session_id)
    access.assert_member(session, user, t.engagement_id)
    return service.to_read(t)


@router.post("/sessions/{session_id}/answer", response_model=service.SessionRead)
def answer(
    session_id: int,
    body: service.AnswerRequest,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> service.SessionRead:
    access.assert_member(session, user, service.get(session, session_id).engagement_id)
    return service.to_read(service.answer(session, user, session_id, body))
