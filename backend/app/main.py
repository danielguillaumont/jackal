"""FastAPI application factory."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api import (
    approach,
    armourer,
    assist,
    audit,
    auth,
    bianca,
    commissions,
    debrief,
    disposal,
    drill,
    engagements,
    health,
    killchain,
    legend,
    mirage,
    norman,
    remediation,
    sinks,
    sniper,
    tabletop,
    tokens,
)
from app.core.boot import enforce_boot
from app.core.config import get_settings
from app.middleware.gate import install_gate_handler

ROUTERS = (
    health,
    auth,
    tokens,
    engagements,
    commissions,
    audit,
    approach,
    legend,
    norman,
    killchain,
    drill,
    mirage,
    armourer,
    sniper,
    assist,
    bianca,
    debrief,
    remediation,
    disposal,
    sinks,
    tabletop,
)


def create_app() -> FastAPI:
    settings = get_settings()
    # Fail-closed in staging/prod if the master keys are insecure; advisory in dev.
    enforce_boot(settings)
    app = FastAPI(
        title="Jackal API",
        version=__version__,
        description=(
            "Authorization-gated, purple-team-native social-engineering engagement platform. "
            "Authorized engagements only. No credential capture, no real-person cloning."
        ),
    )
    from app.middleware.limits import BodySizeLimitMiddleware

    app.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=settings.max_request_bytes,
        upload_max_bytes=settings.max_upload_bytes,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-Request-ID"],
    )
    # Outermost, so requests refused by the size limit or CORS still get an id, a log line and
    # a count.
    from app.core.observability import ObservabilityMiddleware, configure_logging

    configure_logging(settings.log_format, settings.log_level)
    app.add_middleware(ObservabilityMiddleware)
    from app.core.oidc import JwksCache, ReplayCache, http_post_form
    from app.core.ratelimit import LoginThrottle

    app.state.login_throttle = LoginThrottle(settings)
    app.state.oidc_keys = JwksCache(settings)
    app.state.oidc_replay = ReplayCache()
    app.state.oidc_token_post = http_post_form
    from app.modules.commission.streaming import http_post

    app.state.sink_post = http_post
    install_gate_handler(app)
    _install_disposed_handler(app)
    for module in ROUTERS:
        app.include_router(module.router)
    return app


def _install_disposed_handler(app: FastAPI) -> None:
    from fastapi import Request
    from fastapi.responses import JSONResponse

    from app.core.shred import KeyDestroyed

    @app.exception_handler(KeyDestroyed)
    async def _handle(_request: Request, _exc: KeyDestroyed) -> JSONResponse:
        # Nothing about real people can be recorded once an engagement's key is destroyed.
        return JSONResponse(status_code=409, content={"detail": "engagement_disposed"})


app = create_app()
