"""Scoped API tokens for automation: create (shown once), list, revoke.

Creating a token mints a long-lived credential, so it needs a recent sign-in (step-up) and a
browser or bearer session: a token can't mint tokens. See app/core/api_tokens.py.
"""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlmodel import Session, select

from app.core import access, api_tokens, audit
from app.core.clock import utcnow
from app.core.db import get_session
from app.core.rbac import any_user, require_recent_auth
from app.models.api_token import ApiToken
from app.models.enums import Role
from app.models.user import User

router = APIRouter(prefix="/auth/tokens", tags=["auth"])


class TokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    scopes: list[str] = Field(min_length=1, max_length=len(api_tokens.SCOPES))
    ttl_days: int = api_tokens.DEFAULT_TTL_DAYS
    engagement_id: int | None = None


class TokenRead(BaseModel):
    id: int
    name: str
    prefix: str  # jkl_<key id>: identifies the token in lists and logs, without the secret
    owner_id: int
    engagement_id: int | None
    scopes: list[str]
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None


class TokenCreated(TokenRead):
    token: str  # the full token: shown in this response only, never again


class ScopeRead(BaseModel):
    name: str
    description: str
    available_to_you: bool


def _read(row: ApiToken) -> TokenRead:
    assert row.id is not None
    return TokenRead(
        id=row.id,
        name=row.name,
        prefix=f"{api_tokens.PREFIX}{row.key_id}",
        owner_id=row.user_id,
        engagement_id=row.engagement_id,
        scopes=list(row.scopes_json),
        created_at=row.created_at,
        expires_at=row.expires_at,
        last_used_at=row.last_used_at,
        revoked_at=row.revoked_at,
    )


def _audit(session: Session, row: ApiToken, actor: User, action: str) -> None:
    # Engagement-bound tokens are recorded in that engagement's chain.
    if row.engagement_id is not None:
        audit.record(
            session,
            engagement_id=row.engagement_id,
            actor_id=actor.id,
            module="auth",
            action=action,
            payload={
                "token": f"{api_tokens.PREFIX}{row.key_id}",
                "name": row.name,
                "scopes": list(row.scopes_json),
                "expires_at": row.expires_at.isoformat(),
            },
        )
        session.commit()


@router.get("/scopes", response_model=list[ScopeRead])
def list_scopes(user: User = Depends(any_user)) -> list[ScopeRead]:
    mine = api_tokens.scopes_for_role(user.role)
    return [
        ScopeRead(name=n, description=s.description, available_to_you=n in mine)
        for n, s in api_tokens.SCOPES.items()
    ]


@router.post("", response_model=TokenCreated, status_code=201)
def create_token(
    body: TokenCreate,
    user: User = Depends(require_recent_auth),
    session: Session = Depends(get_session),
) -> TokenCreated:
    if body.engagement_id is not None:
        access.assert_member(session, user, body.engagement_id)
    row, token = api_tokens.mint(
        session, user, body.name, body.scopes, body.ttl_days, body.engagement_id
    )
    _audit(session, row, user, "token.created")
    return TokenCreated(**_read(row).model_dump(), token=token)


@router.get("", response_model=list[TokenRead])
def list_tokens(
    user: User = Depends(any_user), session: Session = Depends(get_session)
) -> list[TokenRead]:
    """Your tokens; a lead sees everyone's, to find and revoke a leaked one."""
    query = select(ApiToken).order_by(ApiToken.id)  # type: ignore[arg-type]
    if user.role != Role.lead:
        query = query.where(ApiToken.user_id == user.id)
    return [_read(r) for r in session.exec(query).all()]


@router.delete("/{token_id}", response_model=TokenRead)
def revoke_token(
    token_id: int, user: User = Depends(any_user), session: Session = Depends(get_session)
) -> TokenRead:
    row = session.get(ApiToken, token_id)
    if row is None or (row.user_id != user.id and user.role != Role.lead):
        raise HTTPException(status_code=404, detail="token_not_found")
    if row.revoked_at is None:
        row.revoked_at = utcnow()
        session.add(row)
        session.commit()
        session.refresh(row)
        _audit(session, row, user, "token.revoked")
    return _read(row)
