"""The Sniper (M9): single-target precision planning over the existing modules.

`POST /sniper/targets/{target_id}/plan` is operational: gated on `osint` for a commissioned target,
refused unless the subject is provably fictional, and audited. It plans; it never sends.
"""

from fastapi import APIRouter, Depends
from sqlmodel import Session

from app.core.db import get_session
from app.middleware.gate import OPERATIONAL, GatePass, gated
from app.modules.assist.backends import AssistBackend, get_assist_backend
from app.modules.sniper import service
from app.modules.sniper.schemas import SniperPlan

router = APIRouter(prefix="/sniper", tags=["sniper"])


@router.post("/targets/{target_id}/plan", response_model=SniperPlan, openapi_extra=OPERATIONAL)
def plan(
    gate: GatePass = Depends(gated(service.CHANNEL, module=service.MODULE, action=service.ACTION)),
    session: Session = Depends(get_session),
    backend: AssistBackend = Depends(get_assist_backend),
) -> SniperPlan:
    """Fuse one fictional, commissioned subject's dossier into a timeline and a benign plan."""
    return service.build_plan(session, gate, backend)
