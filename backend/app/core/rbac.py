"""JWT bearer authentication and role-based access control."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlmodel import Session

from app.core.config import get_settings
from app.core.db import get_session
from app.core.security import decode_access_token
from app.models.enums import Role
from app.models.user import User

_bearer = HTTPBearer(auto_error=False)


def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    session: Session = Depends(get_session),
) -> User:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="not_authenticated",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if creds is None:
        raise unauthorized
    try:
        claims = decode_access_token(creds.credentials)
        user_id = int(claims["sub"])
        token_version = int(claims.get("ver", 0))
    except (jwt.PyJWTError, KeyError, ValueError):
        raise unauthorized from None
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
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    user: User = Depends(get_current_user),
) -> User:
    """Step-up authentication for destructive actions.

    The action is allowed only with a freshly issued access token. An older session token is
    refused with 403 ``step_up_required``; the operator re-authenticates (POST /auth/login, the
    one credential route) to mint a fresh token and retries. A stolen long-lived bearer token
    therefore cannot, on its own, perform the hardest-to-undo actions (THREAT_MODEL: token theft).
    """
    assert creds is not None  # get_current_user already rejected a missing/invalid token
    window = timedelta(minutes=get_settings().step_up_window_minutes)
    try:
        iat = int(decode_access_token(creds.credentials)["iat"])
        issued = datetime.fromtimestamp(iat, UTC)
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
