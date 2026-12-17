import hmac
import time
from functools import lru_cache
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel
from sqlalchemy import text
from sqlmodel import Session

from app import __version__
from app.core.boot import check_settings
from app.core.config import get_settings
from app.core.db import get_session
from app.core.observability import METRICS
from app.core.rbac import lead_only
from app.models.user import User

router = APIRouter(tags=["health"])


class Health(BaseModel):
    status: str
    service: str
    version: str


@router.get("/health", response_model=Health)
def health() -> Health:
    """Liveness: the process is up and serving. Touches nothing else, so a slow database never
    gets a healthy API restarted."""
    return Health(status="ok", service="jackal-api", version=__version__)


class ReadyCheck(BaseModel):
    name: str
    ok: bool
    detail: str
    ms: float


class Readiness(BaseModel):
    status: str
    checks: list[ReadyCheck]


ALEMBIC_DIR = Path(__file__).resolve().parents[2] / "alembic"


@lru_cache(maxsize=1)
def expected_schema_heads() -> frozenset[str]:
    """The migration head(s) this build ships, read from the alembic scripts once."""
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    cfg = Config()
    cfg.set_main_option("script_location", str(ALEMBIC_DIR))
    return frozenset(ScriptDirectory.from_config(cfg).get_heads())


def _check_database(session: Session) -> ReadyCheck:
    start = time.perf_counter()
    try:
        session.connection().execute(text("SELECT 1"))
        ok, detail = True, "reachable"
    except Exception as exc:  # any driver error means not ready
        ok, detail = False, f"unreachable: {type(exc).__name__}"
    return ReadyCheck(
        name="database", ok=ok, detail=detail, ms=round((time.perf_counter() - start) * 1000, 1)
    )


def _check_schema(session: Session) -> ReadyCheck:
    """The database is migrated to exactly the revision this build expects. Catches a deploy
    that rolled the image forward but skipped `alembic upgrade head`."""
    start = time.perf_counter()
    try:
        expected = expected_schema_heads()
        rows = session.connection().execute(text("SELECT version_num FROM alembic_version")).all()
        current = frozenset(str(r[0]) for r in rows)
        ok = current == expected
        detail = (
            f"at {','.join(sorted(current))}"
            if ok
            else f"at {','.join(sorted(current)) or 'none'}, expected {','.join(sorted(expected))}"
        )
    except Exception as exc:
        session.rollback()  # PostgreSQL aborts the transaction on a missing table
        ok, detail = False, f"unreadable: {type(exc).__name__}"
    return ReadyCheck(
        name="schema", ok=ok, detail=detail, ms=round((time.perf_counter() - start) * 1000, 1)
    )


@router.get(
    "/health/ready",
    response_model=Readiness,
    responses={503: {"model": Readiness, "description": "Not ready to serve traffic"}},
)
def ready(session: Session = Depends(get_session)) -> JSONResponse:
    """Readiness: the database answers and is migrated to this build's schema. 503 otherwise,
    so a load balancer or orchestrator holds traffic until it is. No secrets in the answer."""
    checks = [_check_database(session)]
    if checks[0].ok:
        checks.append(_check_schema(session))
    ok = all(c.ok for c in checks)
    body = Readiness(status="ready" if ok else "not_ready", checks=checks)
    return JSONResponse(
        status_code=status.HTTP_200_OK if ok else status.HTTP_503_SERVICE_UNAVAILABLE,
        content=body.model_dump(),
    )


@router.get("/metrics", response_class=PlainTextResponse, include_in_schema=False)
def metrics(request: Request) -> PlainTextResponse:
    """Prometheus scrape endpoint. Needs `Authorization: Bearer $JACKAL_METRICS_TOKEN` when that
    is set; without a token it is open in dev and does not exist (404) in staging/prod."""
    s = get_settings()
    if s.metrics_token:
        presented = request.headers.get("authorization", "")
        expected = f"Bearer {s.metrics_token}"
        if not hmac.compare_digest(presented.encode(), expected.encode()):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="metrics_token_required",
                headers={"WWW-Authenticate": "Bearer"},
            )
    elif s.is_production():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
    return PlainTextResponse(METRICS.render(), media_type="text/plain; version=0.0.4")


class PostureFinding(BaseModel):
    level: str
    code: str
    message: str


class SecurityPosture(BaseModel):
    """Deployment security posture. Reports whether master keys are production-grade, WITHOUT
    ever returning a secret value. Lead-only, so posture isn't leaked to low-privilege callers."""

    env: str
    is_production: bool
    secrets_ok: bool
    jwt_key_is_dev_default: bool
    signing_key_is_dev_default: bool
    seal_is_dev_key: bool
    findings: list[PostureFinding]


@router.get("/health/posture", response_model=SecurityPosture)
def posture(_: User = Depends(lead_only)) -> SecurityPosture:
    from app.core import seal
    from app.core.config import DEV_JWT_SECRET, DEV_SIGNING_KEY

    s = get_settings()
    findings = check_settings(s)
    return SecurityPosture(
        env=s.env,
        is_production=s.is_production(),
        secrets_ok=not any(f.level == "error" for f in findings),
        jwt_key_is_dev_default=s.jwt_secret == DEV_JWT_SECRET,
        signing_key_is_dev_default=s.signing_key == DEV_SIGNING_KEY,
        seal_is_dev_key=seal.public_key_info()["dev_key"],
        findings=[PostureFinding(level=f.level, code=f.code, message=f.message) for f in findings],
    )
