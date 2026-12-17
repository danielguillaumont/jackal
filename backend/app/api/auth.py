from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlmodel import Session

from app.core import oidc
from app.core.config import get_settings
from app.core.db import get_session
from app.core.observability import auth_failure
from app.core.ratelimit import LoginThrottle
from app.core.rbac import get_current_user, lead_only, require_recent_auth
from app.core.security import create_access_token, decode_access_token
from app.core.session_cookie import clear_session_cookies, set_session_cookies, wants_cookie
from app.models.user import User
from app.modules.commission import service
from app.modules.commission.schemas import LoginRequest, TokenResponse, UserRead

router = APIRouter(prefix="/auth", tags=["auth"])


class LogoutResponse(BaseModel):
    revoked: bool


class SsoConfig(BaseModel):
    """What the SPA needs to start an authorization-code + PKCE sign-in. All public values."""

    issuer: str
    client_id: str
    authorize_url: str
    token_url: str
    scopes: str
    label: str
    # "browser": the SPA redeems the code (public client). "server": the SPA hands the code to
    # POST /auth/oidc/code and Jackal redeems it with the client secret.
    exchange: str
    hosted_domain: str | None = None


class AuthConfig(BaseModel):
    local_login: bool
    sso: SsoConfig | None


class SsoSignIn(BaseModel):
    """An ID token from the IdP, and the nonce the browser generated for this sign-in."""

    id_token: str = Field(min_length=16, max_length=16_384)
    nonce: str = Field(min_length=16, max_length=256)


class SsoCode(BaseModel):
    """An authorization code for Jackal to redeem server-side, with the PKCE verifier, the
    redirect it was issued to, and the nonce the browser generated."""

    code: str = Field(min_length=8, max_length=4096)
    code_verifier: str = Field(min_length=43, max_length=128)
    redirect_uri: str = Field(min_length=8, max_length=2048)
    nonce: str = Field(min_length=16, max_length=256)


class AccountStateRequest(BaseModel):
    active: bool


class AccountStateResponse(BaseModel):
    user_id: int
    is_active: bool


def to_user_read(u: User) -> UserRead:
    assert u.id is not None
    return UserRead(
        id=u.id,
        email=u.email,
        display_name=u.display_name,
        role=u.role,
        local_password=u.hashed_password != oidc.SSO_ONLY_HASH,
    )


def issue_session(
    user: User, request: Request, response: Response, auth_time: int | None = None
) -> TokenResponse:
    """Mint a session for a signed-in user.

    API clients get the token in the body. The web UI asks for a cookie session
    (`X-Jackal-Session: cookie`): the token goes into an HttpOnly cookie, a CSRF token into a
    readable one, and the body carries no token at all, so page script never holds it."""
    assert user.id is not None
    token = create_access_token(user.id, user.role.value, user.token_version, auth_time)
    if wants_cookie(request):
        settings = get_settings()
        jti = str(decode_access_token(token)["jti"])
        set_session_cookies(response, token, jti, settings)
        return TokenResponse(access_token=None, token_type="cookie", user=to_user_read(user))
    return TokenResponse(access_token=token, user=to_user_read(user))


@router.post("/login", response_model=TokenResponse)
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    session: Session = Depends(get_session),
) -> TokenResponse:
    """Operator sign-in to Jackal itself — the ONLY route that ever receives a password.

    It is pinned as the sole exemption in the §2.1 credential-capture invariant test. The value is
    verified against an Argon2id hash and is never logged, audited, or persisted.

    Production: sign in through the team's IdP (`POST /auth/oidc`) and set JACKAL_LOCAL_LOGIN=off;
    the boot guard refuses a production deployment that has SSO but leaves this route open. It
    exists so the demo runs fully offline.
    """
    if not get_settings().local_login:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="local_login_disabled")
    throttle: LoginThrottle = request.app.state.login_throttle
    key = body.email.strip().lower()
    retry = throttle.retry_after(key)
    if retry:
        auth_failure("login_throttled")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={"reason": "too_many_attempts", "retry_after_seconds": retry},
            headers={"Retry-After": str(retry)},
        )
    user = service.authenticate(session, body.email, body.password)
    if user is None or user.id is None:
        throttle.record_failure(key)
        auth_failure("invalid_credentials")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_credentials")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="account_disabled")
    throttle.record_success(key)
    return issue_session(user, request, response)


@router.get("/config", response_model=AuthConfig)
def auth_config() -> AuthConfig:
    """Unauthenticated: which sign-in methods this deployment offers."""
    settings = get_settings()
    sso = None
    if settings.oidc_enabled() and settings.oidc_authorize_url and settings.oidc_token_url:
        sso = SsoConfig(
            issuer=settings.oidc_issuer,
            client_id=settings.oidc_client_id,
            authorize_url=settings.oidc_authorize_url,
            token_url=settings.oidc_token_url,
            scopes=settings.oidc_scopes,
            label=settings.oidc_label,
            exchange="server" if settings.oidc_server_exchange() else "browser",
            hosted_domain=settings.oidc_hosted_domain or None,
        )
    return AuthConfig(local_login=settings.local_login, sso=sso)


@router.post("/oidc", response_model=TokenResponse)
def sso_sign_in(
    body: SsoSignIn,
    request: Request,
    response: Response,
    session: Session = Depends(get_session),
) -> TokenResponse:
    """Exchange a verified IdP ID token for a Jackal session. No password ever reaches Jackal.

    Refusals are 401/403 with a machine-readable reason (`wrong_audience`, `nonce_mismatch`,
    `token_replayed`, `not_provisioned`, `no_role_assigned`, `mfa_required`, ...)."""
    return _complete_sso(body.id_token, body.nonce, request, response, session)


@router.post("/oidc/code", response_model=TokenResponse)
def sso_code_sign_in(
    body: SsoCode,
    request: Request,
    response: Response,
    session: Session = Depends(get_session),
) -> TokenResponse:
    """Confidential-client sign-in (Google Workspace, or any IdP with a client secret): Jackal
    redeems the authorization code itself, then verifies the ID token exactly as `/auth/oidc`
    does. The client secret and the IdP's access token never reach the browser."""
    settings = get_settings()
    try:
        id_token = oidc.redeem_code(
            body.code,
            body.code_verifier,
            body.redirect_uri,
            settings,
            request.app.state.oidc_token_post,
        )
    except oidc.OidcError as exc:
        auth_failure(f"sso_{exc.reason}")
        raise HTTPException(status_code=exc.status, detail={"reason": exc.reason}) from exc
    return _complete_sso(id_token, body.nonce, request, response, session)


def _complete_sso(
    id_token: str, nonce: str, request: Request, response: Response, session: Session
) -> TokenResponse:
    settings = get_settings()
    try:
        identity = oidc.verify_id_token(
            id_token,
            nonce,
            settings,
            request.app.state.oidc_keys,
            request.app.state.oidc_replay,
        )
        user = oidc.resolve_user(session, identity, settings)
    except oidc.OidcError as exc:
        auth_failure(f"sso_{exc.reason}")
        raise HTTPException(status_code=exc.status, detail={"reason": exc.reason}) from exc
    return issue_session(user, request, response, auth_time=identity.auth_time)


@router.get("/me", response_model=UserRead)
def me(user: User = Depends(get_current_user)) -> UserRead:
    return to_user_read(user)


@router.post("/logout", response_model=LogoutResponse)
def logout(
    response: Response,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> LogoutResponse:
    """Revoke every outstanding token for the caller by bumping their token_version.

    Stateless JWTs can't be individually invalidated, so logout-everywhere is the honest primitive:
    one monotonic counter per user, checked on every request.
    """
    service.bump_token_version(session, user)
    clear_session_cookies(response, get_settings())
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
