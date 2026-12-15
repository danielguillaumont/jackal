from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlmodel import Session

from app.core.db import get_session
from app.core.ratelimit import LoginThrottle
from app.core.rbac import get_current_user, lead_only, require_recent_auth
from app.core.security import create_access_token
from app.models.user import User
from app.modules.commission import service
from app.modules.commission.schemas import LoginRequest, TokenResponse, UserRead

router = APIRouter(prefix="/auth", tags=["auth"])


class LogoutResponse(BaseModel):
    revoked: bool


class AccountStateRequest(BaseModel):
    active: bool


class AccountStateResponse(BaseModel):
    user_id: int
    is_active: bool


def to_user_read(u: User) -> UserRead:
    assert u.id is not None
    return UserRead(id=u.id, email=u.email, display_name=u.display_name, role=u.role)


@router.post("/login", response_model=TokenResponse)
def login(
    body: LoginRequest, request: Request, session: Session = Depends(get_session)
) -> TokenResponse:
    """Operator sign-in to Jackal itself — the ONLY route that ever receives a password.

    It is pinned as the sole exemption in the §2.1 credential-capture invariant test. The value is
    verified against an Argon2id hash and is never logged, audited, or persisted.

    Production note: in a real deployment this local login would be fronted by the client's or
    the red team's SSO with enforced MFA (OIDC/SAML), and local passwords disabled. It exists here
    so the demo runs fully offline.
    """
    throttle: LoginThrottle = request.app.state.login_throttle
    key = body.email.strip().lower()
    retry = throttle.retry_after(key)
    if retry:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={"reason": "too_many_attempts", "retry_after_seconds": retry},
            headers={"Retry-After": str(retry)},
        )
    user = service.authenticate(session, body.email, body.password)
    if user is None or user.id is None:
        throttle.record_failure(key)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_credentials")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="account_disabled")
    throttle.record_success(key)
    return TokenResponse(
        access_token=create_access_token(user.id, user.role.value, user.token_version),
        user=to_user_read(user),
    )


@router.get("/me", response_model=UserRead)
def me(user: User = Depends(get_current_user)) -> UserRead:
    return to_user_read(user)


@router.post("/logout", response_model=LogoutResponse)
def logout(
    user: User = Depends(get_current_user), session: Session = Depends(get_session)
) -> LogoutResponse:
    """Revoke every outstanding token for the caller by bumping their token_version.

    Stateless JWTs can't be individually invalidated, so logout-everywhere is the honest primitive:
    one monotonic counter per user, checked on every request.
    """
    service.bump_token_version(session, user)
    return LogoutResponse(revoked=True)


@router.post("/users/{user_id}/account-state", response_model=AccountStateResponse)
def set_account_state(
    user_id: int,
    body: AccountStateRequest,
    _: User = Depends(lead_only),
    _step_up: User = Depends(require_recent_auth),
    session: Session = Depends(get_session),
) -> AccountStateResponse:
    """Lead-only: disable or re-enable an operator account. Disabling also revokes live tokens.

    This is the compromise-response control: a lead can cut off a suspect operator immediately,
    without rotating the shared JWT secret (which would log everyone out)."""
    target = service.set_user_active(session, user_id, body.active)
    assert target.id is not None
    return AccountStateResponse(user_id=target.id, is_active=target.is_active)
