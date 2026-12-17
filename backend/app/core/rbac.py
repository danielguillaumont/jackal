"""Authentication (bearer token or HttpOnly session cookie) and role-based access control."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlmodel import Session

from app.core import api_tokens
from app.core.config import get_settings
from app.core.db import get_session
from app.core.security import decode_access_token
from app.core.session_cookie import csrf_ok, session_cookie_name
from app.models.enums import Role
from app.models.user import User

_bearer = HTTPBearer(auto_error=False)


def request_token(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> tuple[str, bool] | None:
    """The caller's session token and whether it came from the cookie (True) or a bearer header.

    A bearer header wins: an API client can't be CSRF'd, since another site can't set it."""
    if creds is not None:
        return creds.credentials, False
    cookie = request.cookies.get(session_cookie_name(get_settings()))
    return (cookie, True) if cookie else None


def get_current_user(
    request: Request,
    presented: tuple[str, bool] | None = Depends(request_token),
    session: Session = Depends(get_session),
) -> User:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="not_authenticated",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if presented is None:
        raise unauthorized
    token, via_cookie = presented
    if not via_cookie and api_tokens.looks_like_token(token):
        # Automation credential: scoped, route-allowlisted, optionally engagement-bound.
        return api_tokens.authenticate(session, token, request)
    try:
        claims = decode_access_token(token)
        user_id = int(claims["sub"])
        token_version = int(claims.get("ver", 0))
        jti = str(claims.get("jti", ""))
    except (jwt.PyJWTError, KeyError, ValueError):
        raise unauthorized from None
    if via_cookie and not csrf_ok(request, jti, get_settings()):
        # Checked before the user lookup: a forged cross-site request learns nothing.
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail={"reason": "csrf_failed"})
    user = session.get(User, user_id)
    if user is None or token_version != user.token_version:
        # Unknown user, or a token minted before the user's token_version was bumped (revoked).
        raise unauthorized
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="account_disabled",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_recent_auth(
    presented: tuple[str, bool] | None = Depends(request_token),
    user: User = Depends(get_current_user),
) -> User:
    """Step-up authentication for destructive actions.

    The action is allowed only with a freshly issued access token. An older session token is
    refused with 403 ``step_up_required``; the operator re-authenticates (their password, or a
    forced re-login at the IdP: `prompt=login`, `max_age=0`) to mint a fresh token and retries.
    Freshness is the token's `auth_time`, not its issue time, so a silent IdP session refresh
    does not count. A stolen long-lived bearer token
    therefore cannot, on its own, perform the hardest-to-undo actions (THREAT_MODEL: token theft).
    """
    assert presented is not None  # get_current_user already rejected a missing/invalid token
    if api_tokens.looks_like_token(presented[0]):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"reason": "api_token_cannot_step_up"},
        )
    window = timedelta(minutes=get_settings().step_up_window_minutes)
    try:
        claims = decode_access_token(presented[0])
        # When the person last actually authenticated (see create_access_token). Tokens minted
        # before auth_time existed fall back to iat, which was a password sign-in.
        authenticated = int(claims.get("auth_time", claims["iat"]))
        issued = datetime.fromtimestamp(authenticated, UTC)
    except (jwt.PyJWTError, KeyError, ValueError, OSError, OverflowError):
        issued = datetime.now(UTC) - window - timedelta(seconds=1)
    if datetime.now(UTC) - issued > window:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "reason": "step_up_required",
                "window_seconds": int(window.total_seconds()),
            },
        )
    return user


def require_roles(*roles: Role) -> Callable[..., User]:
    """Dependency factory: allow only the given roles."""

    def _dep(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"reason": "role_forbidden", "required": [r.value for r in roles]},
            )
        return user

    return _dep


# Convenience aliases used across routers.
any_user = get_current_user
writer = require_roles(Role.operator, Role.lead)
lead_only = require_roles(Role.lead)
