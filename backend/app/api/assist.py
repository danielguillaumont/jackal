"""Operator assist (M9 feature E): an optional local-LLM seam, mock by default.

`POST /assist/targets/{target_id}/draft` is operational: OSINT summaries are gated on `osint` and
pretext drafts on the requested delivery channel; both are audited. The engagement report summary
is audited. The default backend is a deterministic mock; no model is called.
"""

from datetime import datetime

from fastapi import APIRouter, Depends
from sqlmodel import Session

from app.core import access
from app.core.clock import get_now
from app.core.db import get_session
from app.core.rbac import any_user, writer
from app.middleware.gate import OPERATIONAL, authorize
from app.models.enums import Channel
from app.models.user import User
from app.modules.assist import service
from app.modules.assist.backends import AssistBackend, get_assist_backend
from app.modules.assist.schemas import AssistBackendRead, AssistDraft, AssistDraftRequest

router = APIRouter(prefix="/assist", tags=["assist"])


@router.get("/backend", response_model=AssistBackendRead)
def backend_info(
    _: User = Depends(any_user), backend: AssistBackend = Depends(get_assist_backend)
) -> AssistBackendRead:
    return AssistBackendRead(
        name=backend.name,
        model_called=backend.model_called,
        note=(
            "Deterministic mock: drafts are composed from your inputs; no model is called."
            if backend.name == "mock"
            else (
                f"Local model '{backend.model}' on this machine (opt-in); every draft is "
                "held to the benign, no-capture and grounding checks."
                if backend.model_called
                else "Local-model backend selected but not configured; drafts are refused."
            )
        ),
    )


@router.post("/targets/{target_id}/draft", response_model=AssistDraft, openapi_extra=OPERATIONAL)
def draft(
    target_id: int,
    body: AssistDraftRequest,
    user: User = Depends(writer),
    session: Session = Depends(get_session),
    now: datetime = Depends(get_now),
    backend: AssistBackend = Depends(get_assist_backend),
) -> AssistDraft:
    """Draft simulation copy for an authorized target (gated + audited)."""
    channel = Channel.osint if body.task == "osint_summary" else Channel(body.channel)
    gate = authorize(
        session,
        target_id=target_id,
        channel=channel,
        actor=user,
        module=service.MODULE,
        action=service.ACTION,
        now=now,
    )
    return service.draft_for_target(session, gate, backend, body.task, Channel(body.channel))


@router.post("/engagements/{engagement_id}/report-summary", response_model=AssistDraft)
def report_summary(
    user: User = Depends(writer),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
    backend: AssistBackend = Depends(get_assist_backend),
) -> AssistDraft:
    """Synthesize an engagement summary from its records (audited)."""
    return service.report_synthesis(session, user, engagement_id, backend)
