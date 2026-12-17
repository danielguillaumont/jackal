"""Engagement close-out routes: legal hold, disposal, and the destruction certificate."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlmodel import Session

from app.core import access
from app.core.db import get_session
from app.core.rbac import lead_only, require_recent_auth
from app.core.schemas import UTCDatetime
from app.models.user import User
from app.modules.commission import disposal

router = APIRouter(tags=["disposal"])


class DisposalRead(BaseModel):
    state: str
    closed_at: UTCDatetime | None
    due_at: UTCDatetime | None
    legal_hold: bool
    legal_hold_reason: str
    disposal_id: int | None
    certificate_sha256: str | None


class HoldRequest(BaseModel):
    reason: str


class DisposeRequest(BaseModel):
    # Typing the engagement's name is the guard against disposing of the wrong one.
    confirm_name: str
    reason: str = "client request"


def _read(s: disposal.DisposalState) -> DisposalRead:
    return DisposalRead(**s.__dict__)


@router.get("/engagements/{engagement_id}/disposal", response_model=DisposalRead)
def disposal_state(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> DisposalRead:
    return _read(disposal.state(session, engagement_id))


@router.post("/engagements/{engagement_id}/legal-hold", response_model=DisposalRead)
def place_hold(
    body: HoldRequest,
    user: User = Depends(lead_only),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> DisposalRead:
    return _read(
        disposal.set_legal_hold(session, user, engagement_id, hold=True, reason=body.reason)
    )


@router.delete("/engagements/{engagement_id}/legal-hold", response_model=DisposalRead)
def release_hold(
    user: User = Depends(require_recent_auth),
    _lead: User = Depends(lead_only),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> DisposalRead:
    return _read(disposal.set_legal_hold(session, user, engagement_id, hold=False))


@router.post("/engagements/{engagement_id}/dispose", response_model=DisposalRead)
def dispose(
    body: DisposeRequest,
    user: User = Depends(require_recent_auth),
    _lead: User = Depends(lead_only),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> DisposalRead:
    """Destroy the engagement's personal data now. Irreversible: lead only, fresh sign-in, and
    the engagement's exact name typed back."""
    e = disposal._engagement(session, engagement_id)
    if body.confirm_name.strip() != e.name:
        raise HTTPException(status_code=422, detail="confirm_name_mismatch")
    disposal.dispose(session, user, engagement_id, reason=body.reason.strip() or "client request")
    return _read(disposal.state(session, engagement_id))


@router.get("/engagements/{engagement_id}/disposal/certificate")
def certificate(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> JSONResponse:
    """The sealed destruction certificate. Verify it offline with scripts/verify_receipt.py."""
    cert: dict[str, Any] | None = disposal.certificate(session, engagement_id)
    if cert is None:
        raise HTTPException(status_code=404, detail="not_disposed")
    return JSONResponse(
        cert,
        headers={
            "Content-Disposition": (
                f'attachment; filename="disposal-certificate-{engagement_id}.json"'
            )
        },
    )
