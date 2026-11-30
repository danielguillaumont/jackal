"""The Debrief — one click to a client report (Markdown + PDF).

Reporting only: it reads recorded data and acts on no target, so it is RBAC-gated rather than
target-gated. Generation is audited with the report's SHA-256 so a delivered copy can be checked
against the chain. Client observers can read and download, but not generate.
"""

from datetime import datetime

from fastapi import APIRouter, Depends, Response
from sqlmodel import Session

from app.core.clock import get_now
from app.core.db import get_session
from app.core.rbac import any_user, writer
from app.models.user import User
from app.modules.commission import service as commission
from app.modules.debrief import service
from app.modules.debrief.schemas import Audience, DebriefRead, DebriefSummary

router = APIRouter(tags=["debrief"])


@router.post("/engagements/{engagement_id}/debriefs", response_model=DebriefRead, status_code=201)
def generate_debrief(
    engagement_id: int,
    user: User = Depends(writer),
    session: Session = Depends(get_session),
    now: datetime = Depends(get_now),
) -> DebriefRead:
    return service.to_read(service.generate(session, user, engagement_id, now))


@router.get("/engagements/{engagement_id}/debriefs", response_model=list[DebriefSummary])
def list_debriefs(
    engagement_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> list[DebriefSummary]:
    commission.get_engagement(session, engagement_id)
    return [service.to_summary(r) for r in service.list_for(session, engagement_id)]


@router.get("/debriefs/{debrief_id}", response_model=DebriefRead)
def get_debrief(
    debrief_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> DebriefRead:
    return service.to_read(service.get(session, debrief_id))


@router.get("/debriefs/{debrief_id}/report.md")
def download_markdown(
    debrief_id: int,
    audience: Audience = "technical",
    _: User = Depends(any_user),
    session: Session = Depends(get_session),
) -> Response:
    r = service.get(session, debrief_id)
    text = service.variant_markdown(r, audience)
    return Response(
        content=text,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{service.filename(r, "md", audience)}"'
            ),
            "X-Report-SHA256": service.variant_hashes(r)[audience],
            "X-Report-Audience": audience,
        },
    )


@router.get("/debriefs/{debrief_id}/report.pdf")
def download_pdf(
    debrief_id: int,
    audience: Audience = "technical",
    _: User = Depends(any_user),
    session: Session = Depends(get_session),
) -> Response:
    r = service.get(session, debrief_id)
    return Response(
        content=service.export_pdf(r, audience),
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{service.filename(r, "pdf", audience)}"'
            ),
            "X-Report-Audience": audience,
        },
    )
