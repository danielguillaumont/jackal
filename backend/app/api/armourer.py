"""The Armourer — offline review of MCP server and agent-skill manifests.

Kept apart from the Mirage router on purpose: no Mirage route accepts anything but a target id
(the AI red-team invariant), and a manifest under review is never sent to any agent. The review
reads data only, touches no target and runs nothing, so it is not gated; any signed-in user can
check a manifest before install.

A review can optionally name an engagement, in which case the *verdict* (never the manifest
contents) is appended to that engagement's audit chain, so a pre-install check done as part of an
engagement is recorded like any other operator action.
"""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.encoders import jsonable_encoder
from pydantic import ValidationError
from sqlmodel import Session

from app.core import access, audit
from app.core.db import get_session
from app.core.rbac import any_user
from app.models.engagement import Engagement
from app.models.user import User
from app.modules.mirage import armourer

router = APIRouter(prefix="/armourer", tags=["armourer"])


@router.get("/samples", response_model=list[armourer.SampleSummary])
def samples(_: User = Depends(any_user)) -> list[armourer.SampleSummary]:
    return armourer.samples()


@router.get("/samples/{sample_id}")
def sample(sample_id: str, _: User = Depends(any_user)) -> dict[str, Any]:
    raw = armourer.sample(sample_id)
    if raw is None:
        raise HTTPException(status_code=404, detail="sample_not_found")
    return {"manifest": raw, "review": armourer.review(raw).model_dump()}


@router.post("/review", response_model=armourer.Review)
def review(
    body: armourer.ReviewRequest,
    user: User = Depends(any_user),
    session: Session = Depends(get_session),
) -> armourer.Review:
    try:
        result = armourer.review(body.manifest, body.pinned_sha256)
    except ValidationError as exc:
        raise HTTPException(
            status_code=422, detail=jsonable_encoder(exc.errors(include_url=False))
        ) from exc
    if body.engagement_id is not None:
        if session.get(Engagement, body.engagement_id) is None:
            raise HTTPException(status_code=404, detail="engagement_not_found")
        access.assert_member(session, user, body.engagement_id)
        # Record the verdict only — the manifest itself is never written to the audit log.
        audit.record(
            session,
            engagement_id=body.engagement_id,
            actor_id=user.id,
            module="armourer",
            action="armourer.reviewed",
            payload={
                "manifest_sha256": result.manifest_sha256,
                "name": result.name,
                "kind": result.kind,
                "publisher": result.publisher,
                "verdict": result.verdict,
                "risk_score": result.risk_score,
                "finding_count": len(result.findings),
            },
        )
        session.commit()
    return result
