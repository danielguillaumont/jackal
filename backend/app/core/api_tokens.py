"""Scoped API tokens for automation: a CI job uploading a Test Fire, a SIEM pulling the ledger.

Without these, a pipeline had to sign in as an operator and hold a full session. A token is
narrower on every axis:

- **Scopes.** Each token carries a few scopes (`testfire:write`, `audit:read`, ...), and a scope
  can only be granted to an owner whose role could do the same thing in the UI.
- **Routes.** A token works only on the routes listed in `TOKEN_ROUTES`, each tied to one scope.
  Anything else, including minting more tokens, is refused with `token_route_not_allowed`. No
  operational route (one that acts on a target) is on the list, and a test pins that.
- **Engagement.** A token can be bound to one engagement and is refused on any other.
- **Time.** Tokens expire (at most `MAX_TTL_DAYS`) and can be revoked. They never satisfy step-up.
- **Identity.** A token acts as its owner, so engagement membership, a disabled account and a
  role change all apply to it on the next request.

Format: `jkl_<key id>_<secret>`. Only SHA-256(secret) is stored; the token is shown once.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, Request, status
from sqlmodel import Session, select

from app.core.clock import utcnow
from app.core.observability import auth_failure
from app.models.api_token import ApiToken
from app.models.enums import Role
from app.models.user import User

PREFIX = "jkl_"
MAX_TTL_DAYS = 90
DEFAULT_TTL_DAYS = 30


@dataclass(frozen=True)
class Scope:
    description: str
    roles: frozenset[Role]


_ANY = frozenset(Role)
_WRITERS = frozenset({Role.operator, Role.lead})

SCOPES: dict[str, Scope] = {
    "testfire:write": Scope("Run the detections on uploaded log exports", _WRITERS),
    "testfire:read": Scope("Read Test Fire run summaries", _ANY),
    "detections:read": Scope("Download the detection pack and detection strategies", _ANY),
    "ledger:read": Scope("Read the detection ledger and scorecard", _ANY),
    "audit:read": Scope("Read and verify the audit chain and its checkpoints", _ANY),
    "evidence:export": Scope("Export the sealed evidence bundle", _ANY),
}

# (method, route template) -> the scope it needs. The only routes a token can reach.
TOKEN_ROUTES: dict[tuple[str, str], str] = {
    ("POST", "/bianca/engagements/{engagement_id}/test-fire"): "testfire:write",
    ("GET", "/bianca/engagements/{engagement_id}/test-fire"): "testfire:read",
    ("GET", "/bianca/engagements/{engagement_id}/test-fire/drift"): "testfire:read",
    ("GET", "/bianca/sigma-pack.zip"): "detections:read",
    ("GET", "/bianca/detection-strategies"): "detections:read",
    ("GET", "/bianca/engagements/{engagement_id}/ledger"): "ledger:read",
    ("GET", "/bianca/engagements/{engagement_id}/scorecard"): "ledger:read",
    ("GET", "/engagements/{engagement_id}/audit"): "audit:read",
    ("GET", "/engagements/{engagement_id}/audit/verify"): "audit:read",
    ("GET", "/engagements/{engagement_id}/checkpoints/verify"): "audit:read",
    ("POST", "/engagements/{engagement_id}/evidence-bundle"): "evidence:export",
}


def _digest(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def looks_like_token(value: str) -> bool:
    return value.startswith(PREFIX)


def mint(
    session: Session,
    owner: User,
    name: str,
    scopes: list[str],
    ttl_days: int,
    engagement_id: int | None,
) -> tuple[ApiToken, str]:
    """Create a token. Returns the stored row and the plaintext token (shown once)."""
    assert owner.id is not None
    unknown = sorted(set(scopes) - set(SCOPES))
    if unknown or not scopes:
        raise HTTPException(
            status_code=422, detail={"reason": "unknown_scope", "scopes": unknown or scopes}
        )
    beyond_role = sorted(s for s in set(scopes) if owner.role not in SCOPES[s].roles)
    if beyond_role:
        raise HTTPException(
            status_code=403, detail={"reason": "scope_beyond_role", "scopes": beyond_role}
        )
    if not 1 <= ttl_days <= MAX_TTL_DAYS:
        raise HTTPException(
            status_code=422, detail={"reason": "ttl_out_of_range", "max_days": MAX_TTL_DAYS}
        )
    key_id = secrets.token_hex(6)
    secret = secrets.token_urlsafe(32)
    row = ApiToken(
        key_id=key_id,
        secret_sha256=_digest(secret),
        user_id=owner.id,
        engagement_id=engagement_id,
        name=name,
        scopes_json=sorted(set(scopes)),
        expires_at=utcnow() + timedelta(days=ttl_days),
    )
    session.add(row)
    session.commit()
    session.refresh(row)
    return row, f"{PREFIX}{key_id}_{secret}"


def _refuse(reason: str, code: int = status.HTTP_401_UNAUTHORIZED) -> HTTPException:
    auth_failure(f"api_token_{reason}")
    headers = {"WWW-Authenticate": "Bearer"} if code == status.HTTP_401_UNAUTHORIZED else None
    return HTTPException(status_code=code, detail={"reason": reason}, headers=headers)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def authenticate(session: Session, raw: str, request: Request) -> User:
    """Resolve a presented token to its owner, after every check above. Raises on refusal."""
    body = raw[len(PREFIX) :]
    key_id, sep, secret = body.partition("_")
    if not sep or not key_id or not secret:
        raise _refuse("invalid_token")
    row = session.exec(select(ApiToken).where(ApiToken.key_id == key_id)).first()
    if row is None or not hmac.compare_digest(row.secret_sha256, _digest(secret)):
        raise _refuse("invalid_token")
    now = utcnow()
    if row.revoked_at is not None:
        raise _refuse("token_revoked")
    if _aware(row.expires_at) <= now:
        raise _refuse("token_expired")

    route = request.scope.get("route")
    template = getattr(route, "path", "")
    needed = TOKEN_ROUTES.get((request.method.upper(), template))
    if needed is None:
        raise _refuse("token_route_not_allowed", status.HTTP_403_FORBIDDEN)
    if needed not in row.scopes_json:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"reason": "insufficient_scope", "required": needed},
        )
    if row.engagement_id is not None:
        asked = request.path_params.get("engagement_id")
        if asked is not None and str(asked) != str(row.engagement_id):
            raise _refuse("token_engagement_mismatch", status.HTTP_403_FORBIDDEN)

    user = session.get(User, row.user_id)
    if user is None:
        raise _refuse("invalid_token")
    if not user.is_active:
        raise _refuse("account_disabled", status.HTTP_403_FORBIDDEN)
    if needed not in scopes_for_role(user.role):
        # The owner's role changed since the token was minted: the token can't outrank them.
        raise _refuse("scope_beyond_role", status.HTTP_403_FORBIDDEN)

    row.last_used_at = now
    session.add(row)
    session.commit()
    request.state.api_token_id = row.id
    return user


def scopes_for_role(role: Role) -> set[str]:
    return {name for name, scope in SCOPES.items() if role in scope.roles}
