from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.core.boot import check_settings
from app.core.config import get_settings
from app.core.rbac import lead_only
from app.models.user import User

router = APIRouter(tags=["health"])


class Health(BaseModel):
    status: str
    service: str


@router.get("/health", response_model=Health)
def health() -> Health:
    return Health(status="ok", service="jackal-api")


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
