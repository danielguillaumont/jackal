"""The Armourer — offline review of MCP server and agent-skill manifests.

Kept apart from the Mirage router on purpose: no Mirage route accepts anything but a target id
(the AI red-team invariant), and a manifest under review is never sent to any agent. The review
reads data only, touches no target and runs nothing, so it is not gated; any signed-in user can
check a manifest before install.
"""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.encoders import jsonable_encoder
from pydantic import ValidationError

from app.core.rbac import any_user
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
def review(body: armourer.ReviewRequest, _: User = Depends(any_user)) -> armourer.Review:
    try:
        return armourer.review(body.manifest, body.pinned_sha256)
    except ValidationError as exc:
        raise HTTPException(
            status_code=422, detail=jsonable_encoder(exc.errors(include_url=False))
        ) from exc
