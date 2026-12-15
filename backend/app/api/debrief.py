"""The Debrief — one click to a client report (Markdown + PDF).

Reporting only: it reads recorded data and acts on no target, so it is RBAC-gated rather than
target-gated. Generation is audited with the report's SHA-256 so a delivered copy can be checked
against the chain. Client observers can read and download, but not generate.
"""

from datetime import datetime

from fastapi import APIRouter, Depends, Response
from sqlmodel import Session

from app.core import access
from app.core.clock import get_now
from app.core.db import get_session
from app.core.rbac import get_current_user, writer
from app.models.user import User
from app.modules.debrief import evidence, service
from app.modules.debrief.schemas import Audience, DebriefRead, DebriefSummary

router = APIRouter(tags=["debrief"])


@router.post("/engagements/{engagement_id}/debriefs", response_model=DebriefRead, status_code=201)
def generate_debrief(
    user: User = Depends(writer),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
    now: datetime = Depends(get_now),
) -> DebriefRead:
    return service.to_read(service.generate(session, user, engagement_id, now))


@router.get("/engagements/{engagement_id}/debriefs", response_model=list[DebriefSummary])
def list_debriefs(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> list[DebriefSummary]:
    return [service.to_summary(r) for r in service.list_for(session, engagement_id)]


@router.get("/debriefs/{debrief_id}", response_model=DebriefRead)
def get_debrief(
    debrief_id: int,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> DebriefRead:
    r = service.get(session, debrief_id)
    access.assert_member(session, user, r.engagement_id)
    return service.to_read(r)


@router.get("/debriefs/{debrief_id}/report.md")
def download_markdown(
    debrief_id: int,
    audience: Audience = "technical",
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> Response:
    r = service.get(session, debrief_id)
    access.assert_member(session, user, r.engagement_id)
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
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> Response:
    r = service.get(session, debrief_id)
    access.assert_member(session, user, r.engagement_id)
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


@router.post("/engagements/{engagement_id}/evidence-bundle")
def export_evidence_bundle(
    user: User = Depends(get_current_user),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> Response:
    """Assemble the engagement's full chain of custody into one sealed, offline-verifiable ZIP.

    Any member (client observers included — this is the regulator-facing artifact) may export it.
    The export is recorded as a single audit event, and its SHA-256 is returned in a header so a
    delivered copy can be tied back to the chain.
    """
    data, summary = evidence.build_bundle(session, user, engagement_id)
    return Response(
        content=data,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{evidence.filename(engagement_id)}"',
            "X-Bundle-SHA256": summary["sha256"],
        },
    )
