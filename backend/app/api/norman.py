"""Norman — campaign builder + benign simulation routes.

Campaign launch is the operational, gated action: each recipient target must be authorized for
the campaign's channel before any `sent` event is emitted. Assembly, rendering, stepping the
vishing script and viewing IOCs are RBAC-gated and audited where they change state, but are not
target-operational. There is deliberately no route that accepts a submitted credential.
"""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlmodel import Session

from app.core import access
from app.core.clock import get_now
from app.core.db import get_session
from app.core.rbac import any_user, get_current_user, writer
from app.middleware.gate import OPERATIONAL
from app.models.user import User
from app.modules.norman import courier, detectability, service
from app.modules.norman.schemas import (
    AdvanceRequest,
    CampaignCreate,
    CampaignRead,
    IocPanel,
    LandingPage,
    LaunchResult,
    PretextRead,
    PreviewRequest,
    RenderedPretext,
    SimStats,
    VishingStepResult,
)

router = APIRouter(prefix="/norman", tags=["norman"])


@router.get("/pretexts", response_model=list[PretextRead])
def list_pretexts(
    _: User = Depends(any_user), session: Session = Depends(get_session)
) -> list[PretextRead]:
    return [service.to_pretext_read(p) for p in service.list_pretexts(session)]


def _campaign_member(campaign_id: int, user: User, session: Session) -> None:
    access.assert_member(session, user, service.get_campaign(session, campaign_id).engagement_id)


@router.get("/engagements/{engagement_id}/campaigns", response_model=list[CampaignRead])
def list_campaigns(
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> list[CampaignRead]:
    return [
        service.to_campaign_read(session, c) for c in service.list_campaigns(session, engagement_id)
    ]


@router.post("/engagements/{engagement_id}/campaigns", response_model=CampaignRead, status_code=201)
def assemble_campaign(
    body: CampaignCreate,
    user: User = Depends(writer),
    engagement_id: int = Depends(access.require_engagement_access),
    session: Session = Depends(get_session),
) -> CampaignRead:
    c = service.assemble_campaign(session, user, engagement_id, body)
    return service.to_campaign_read(session, c)


@router.get("/campaigns/{campaign_id}", response_model=CampaignRead)
def get_campaign(
    campaign_id: int,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> CampaignRead:
    _campaign_member(campaign_id, user, session)
    return service.to_campaign_read(session, service.get_campaign(session, campaign_id))


@router.post("/campaigns/{campaign_id}/preview", response_model=RenderedPretext)
def preview(
    campaign_id: int,
    body: PreviewRequest,
    user: User = Depends(writer),
    session: Session = Depends(get_session),
) -> RenderedPretext:
    _campaign_member(campaign_id, user, session)
    return service.render_pretext(session, campaign_id, body.recipient_target_id)


@router.post(
    "/campaigns/{campaign_id}/launch", response_model=LaunchResult, openapi_extra=OPERATIONAL
)
def launch(
    campaign_id: int,
    user: User = Depends(writer),
    session: Session = Depends(get_session),
    now: datetime = Depends(get_now),
) -> LaunchResult:
    """Launch the simulation. Every recipient target is gated on the campaign's channel first."""
    _campaign_member(campaign_id, user, session)
    return service.launch_gated(session, campaign_id, user, now)


@router.post(
    "/campaigns/{campaign_id}/courier/import",
    response_model=courier.ImportReport,
    status_code=201,
)
async def courier_import(
    campaign_id: int,
    request: Request,
    user: User = Depends(writer),
    session: Session = Depends(get_session),
) -> courier.ImportReport:
    """The Courier: import a real delivery platform's results (GoPhish JSON or CSV, the raw
    request body) as engagement events. Every event is checked against the commission at the
    time it happened; rows outside it are refused and counted in the audit entry. An export that
    carries captured form data is refused whole (safety invariant §2.1)."""
    _campaign_member(campaign_id, user, session)
    data = await request.body()
    return courier.import_results(session, user, service.get_campaign(session, campaign_id), data)


@router.post("/campaigns/{campaign_id}/advance", response_model=CampaignRead)
def advance(
    campaign_id: int,
    body: AdvanceRequest,
    user: User = Depends(writer),
    session: Session = Depends(get_session),
) -> CampaignRead:
    _campaign_member(campaign_id, user, session)
    return service.advance(session, user, campaign_id, body)


@router.get("/campaigns/{campaign_id}/stats", response_model=SimStats)
def stats(
    campaign_id: int,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> SimStats:
    _campaign_member(campaign_id, user, session)
    return service.stats(session, campaign_id)


@router.get(
    "/campaigns/{campaign_id}/detectability", response_model=detectability.DetectabilityRead
)
def campaign_detectability(
    campaign_id: int,
    assume: list[str] = Query(default=[], description="Rubric factor ids to assume (what-if)"),
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> detectability.DetectabilityRead:
    """Likely detectability of the campaign and which Bianca detections would fire. Read-only."""
    _campaign_member(campaign_id, user, session)
    c = service.get_campaign(session, campaign_id)
    try:
        return detectability.score_campaign(session, c, assume=set(assume))
    except detectability.RubricError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/campaigns/{campaign_id}/iocs", response_model=IocPanel)
def iocs(
    campaign_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> IocPanel:
    return service.ioc_panel(session, campaign_id)


@router.get("/campaigns/{campaign_id}/vishing", response_model=VishingStepResult)
def vishing_step(
    campaign_id: int,
    node: str | None = None,
    _: User = Depends(any_user),
    session: Session = Depends(get_session),
) -> VishingStepResult:
    return service.vishing_step(session, campaign_id, node)


@router.get("/campaigns/{campaign_id}/landing", response_model=LandingPage)
def landing(
    campaign_id: int, _: User = Depends(any_user), session: Session = Depends(get_session)
) -> LandingPage:
    c = service.get_campaign(session, campaign_id)
    return service.landing_page(session, c.landing_token)


@router.get("/training/{token}", response_class=Response)
def training_page(token: str, session: Session = Depends(get_session)) -> Response:
    """The static awareness page a simulated click resolves to. Public, inert, collects nothing."""
    return Response(content=service.landing_html(session, token), media_type="text/html")
