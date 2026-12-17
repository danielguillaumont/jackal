"""Audit streaming routes: send an engagement's audit chain to the client's SIEM."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlmodel import Session

from app.core import access
from app.core.db import get_session
from app.core.rbac import lead_only, require_recent_auth
from app.core.schemas import UTCDatetime
from app.models.audit_sink import AuditSink
from app.models.user import User
from app.modules.commission import streaming

router = APIRouter(tags=["audit streaming"])


class SinkCreate(BaseModel):
    name: str = "SIEM"
    url: str
    format: str = "json"


class SinkRead(BaseModel):
    id: int
    engagement_id: int
    name: str
    url: str
    format: str
    enabled: bool
    cursor: int
    pending: int
    delivered: int
    failures: int
    last_error: str
    last_delivery_at: UTCDatetime | None
    next_attempt_at: UTCDatetime | None
    created_at: UTCDatetime
    # Present once, in the create response.
    secret: str | None = None


class DeliveryResult(BaseModel):
    sent: int
    status: str
    error: str | None = None


def _read(session: Session, s: AuditSink, secret: str | None = None) -> SinkRead:
    assert s.id is not None
    return SinkRead(
        id=s.id,
        engagement_id=s.engagement_id,
        name=s.name,
        url=s.url,
        format=s.format,
        enabled=s.enabled,
        cursor=s.cursor,
        pending=streaming.pending(session, s),
        delivered=s.delivered,
        failures=s.failures,
        last_error=s.last_error,
        last_delivery_at=s.last_delivery_at,
        next_attempt_at=s.next_attempt_at,
        created_at=s.created_at,
        secret=secret,
    )


def _sink(session: Session, user: User, sink_id: int) -> AuditSink:
    sink = streaming.get(session, sink_id)
    access.assert_member(session, user, sink.engagement_id)
    return sink


@router.get("/engagements/{engagement_id}/siem-sinks", response_model=list[SinkRead])
def list_sinks(
    _: User = Depends(lead_only),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> list[SinkRead]:
    return [_read(session, s) for s in streaming.for_engagement(session, engagement_id)]


@router.post("/engagements/{engagement_id}/siem-sinks", response_model=SinkRead, status_code=201)
def create_sink(
    body: SinkCreate,
    user: User = Depends(require_recent_auth),
    _lead: User = Depends(lead_only),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> SinkRead:
    """Start streaming. The HMAC secret is returned once; give it to the receiver."""
    sink, secret = streaming.create(
        session, user, engagement_id, name=body.name, url=body.url, fmt=body.format
    )
    return _read(session, sink, secret)


@router.delete("/siem-sinks/{sink_id}", response_model=SinkRead)
def disable_sink(
    sink_id: int,
    user: User = Depends(require_recent_auth),
    _lead: User = Depends(lead_only),
    session: Session = Depends(get_session),
) -> SinkRead:
    """Stop streaming. Recorded in the chain, so the SIEM sees the stream end on purpose."""
    sink = _sink(session, user, sink_id)
    streaming.remove(session, user, sink)
    return _read(session, sink)


@router.post("/siem-sinks/{sink_id}/deliver", response_model=DeliveryResult)
def deliver_now(
    sink_id: int,
    request: Request,
    user: User = Depends(lead_only),
    session: Session = Depends(get_session),
) -> DeliveryResult:
    sink = _sink(session, user, sink_id)
    if not sink.enabled:
        raise HTTPException(status_code=409, detail="sink_disabled")
    post: Any = getattr(request.app.state, "sink_post", streaming.http_post)
    return DeliveryResult(**streaming.deliver(session, sink, post, force=True))
