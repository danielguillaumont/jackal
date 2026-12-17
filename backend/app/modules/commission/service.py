"""Commission module services: engagements, targets, commissions, kill switch.

Routes stay thin and call these functions. Each state change is written to the audit chain in
the same transaction as the change itself.
"""

from __future__ import annotations

from fastapi import HTTPException, status
from sqlmodel import Session, col, select

from app.core import audit, shred
from app.core.clock import utcnow
from app.core.config import get_settings
from app.core.security import hash_password, needs_rehash, verify_password
from app.models.engagement import Commission, Engagement, Target
from app.models.enums import CommissionStatus, EngagementStatus
from app.models.membership import EngagementMembership
from app.models.user import User
from app.modules.commission import signing
from app.modules.commission.schemas import (
    AuditEventRead,
    CommissionCreate,
    CommissionRead,
    EngagementCreate,
    EngagementRead,
    TargetCreate,
    TargetRead,
)

MODULE = "commission"


def _not_found(what: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"{what}_not_found")


def _conflict(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=detail)


# --- auth ------------------------------------------------------------------


def authenticate(session: Session, email: str, password: str) -> User | None:
    user = session.exec(select(User).where(User.email == email.lower())).first()
    if user is None or not verify_password(password, user.hashed_password):
        return None
    if needs_rehash(user.hashed_password):
        # Transparently upgrade legacy/outdated hashes to current Argon2id parameters.
        user.hashed_password = hash_password(password)
        session.add(user)
        session.commit()
        session.refresh(user)
    return user


def bump_token_version(session: Session, user: User) -> User:
    """Invalidate every outstanding token for the user (logout-everywhere)."""
    user.token_version += 1
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


def set_user_active(session: Session, user_id: int, active: bool) -> User:
    """Enable/disable an account. Disabling also revokes live tokens via a token_version bump."""
    user = session.get(User, user_id)
    if user is None:
        raise _not_found("user")
    user.is_active = active
    if not active:
        user.token_version += 1
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


# --- engagements -----------------------------------------------------------


def to_engagement_read(e: Engagement) -> EngagementRead:
    assert e.id is not None
    return EngagementRead(
        id=e.id,
        name=e.name,
        client_name=e.client_name,
        status=e.status,
        created_at=e.created_at,
        closed_at=e.closed_at,
    )


def get_engagement(session: Session, engagement_id: int) -> Engagement:
    e = session.get(Engagement, engagement_id)
    if e is None:
        raise _not_found("engagement")
    return e


def list_engagements(session: Session) -> list[Engagement]:
    return list(session.exec(select(Engagement).order_by(col(Engagement.id))).all())


def create_engagement(session: Session, actor: User, data: EngagementCreate) -> Engagement:
    e = Engagement(name=data.name, client_name=data.client_name)
    session.add(e)
    session.flush()
    assert e.id is not None
    # The creator becomes the first member, so a new engagement is never world-readable.
    if actor.id is not None:
        session.add(EngagementMembership(engagement_id=e.id, user_id=actor.id))
    audit.record(
        session,
        engagement_id=e.id,
        actor_id=actor.id,
        module=MODULE,
        action="engagement.created",
        payload={"name": e.name, "client_name": e.client_name},
    )
    session.commit()
    session.refresh(e)
    return e


# --- membership (per-engagement entitlement) -------------------------------


def list_members(session: Session, engagement_id: int) -> list[User]:
    get_engagement(session, engagement_id)
    rows = session.exec(
        select(EngagementMembership).where(EngagementMembership.engagement_id == engagement_id)
    ).all()
    users = [session.get(User, m.user_id) for m in rows]
    return [u for u in users if u is not None]


def add_member(session: Session, actor: User, engagement_id: int, user_id: int) -> User:
    get_engagement(session, engagement_id)
    target = session.get(User, user_id)
    if target is None:
        raise _not_found("user")
    existing = session.exec(
        select(EngagementMembership).where(
            EngagementMembership.engagement_id == engagement_id,
            EngagementMembership.user_id == user_id,
        )
    ).first()
    if existing is None:
        session.add(EngagementMembership(engagement_id=engagement_id, user_id=user_id))
        audit.record(
            session,
            engagement_id=engagement_id,
            actor_id=actor.id,
            module=MODULE,
            action="member.added",
            payload={"user_id": user_id},
        )
        session.commit()
    return target


def remove_member(session: Session, actor: User, engagement_id: int, user_id: int) -> None:
    get_engagement(session, engagement_id)
    row = session.exec(
        select(EngagementMembership).where(
            EngagementMembership.engagement_id == engagement_id,
            EngagementMembership.user_id == user_id,
        )
    ).first()
    if row is not None:
        session.delete(row)
        audit.record(
            session,
            engagement_id=engagement_id,
            actor_id=actor.id,
            module=MODULE,
            action="member.removed",
            payload={"user_id": user_id},
        )
        session.commit()


def close_engagement(session: Session, actor: User, engagement_id: int) -> Engagement:
    e = get_engagement(session, engagement_id)
    if e.status == EngagementStatus.closed:
        raise _conflict("engagement_already_closed")
    e.status = EngagementStatus.closed
    e.closed_at = utcnow()
    session.add(e)
    audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="engagement.closed",
    )
    session.commit()
    session.refresh(e)
    return e


# --- targets ---------------------------------------------------------------


def to_target_read(t: Target) -> TargetRead:
    assert t.id is not None
    return TargetRead(
        id=t.id,
        engagement_id=t.engagement_id,
        kind=t.kind,
        name=t.name,
        org=t.org,
        attributes=t.attributes_json,
    )


def get_target(session: Session, target_id: int) -> Target:
    t = session.get(Target, target_id)
    if t is None:
        raise _not_found("target")
    return t


def list_targets(session: Session, engagement_id: int) -> list[Target]:
    get_engagement(session, engagement_id)
    return list(
        session.exec(
            select(Target).where(Target.engagement_id == engagement_id).order_by(col(Target.id))
        ).all()
    )


def add_target(session: Session, actor: User, engagement_id: int, data: TargetCreate) -> Target:
    get_engagement(session, engagement_id)
    t = Target(
        engagement_id=engagement_id,
        kind=data.kind,
        name=data.name,
        org=data.org,
        attributes_json=data.attributes,
    )
    session.add(t)
    session.flush()
    audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="target.added",
        # The name is personal data in an append-only record: encrypt it under the engagement key
        # so disposal can destroy it without editing the chain.
        payload={
            "target_id": t.id,
            "name": shred.protect(session, engagement_id, t.name),
            "kind": t.kind.value,
        },
    )
    session.commit()
    session.refresh(t)
    return t


# --- commissions -----------------------------------------------------------


def to_commission_read(session: Session, c: Commission) -> CommissionRead:
    assert c.id is not None
    signer = session.get(User, c.signed_by) if c.signed_by else None
    drafter = session.get(User, c.drafted_by) if c.drafted_by else None
    return CommissionRead(
        id=c.id,
        engagement_id=c.engagement_id,
        drafted_by=c.drafted_by,
        drafted_by_name=(drafter.display_name or drafter.email) if drafter else None,
        scope=c.scope_json,
        roe_text=c.roe_text,
        allowlist=c.allowlist_json,
        channels=c.channels_json,
        valid_from=c.valid_from,
        valid_to=c.valid_to,
        signed_by=c.signed_by,
        signed_by_name=(signer.display_name or signer.email) if signer else None,
        signed_at=c.signed_at,
        signature_hash=c.signature_hash,
        signature_valid=signing.signature_valid(c, get_settings().signing_key),
        kill_switch_engaged=c.kill_switch_engaged,
        status=c.status,
        created_at=c.created_at,
    )


def get_commission(session: Session, commission_id: int) -> Commission:
    c = session.get(Commission, commission_id)
    if c is None:
        raise _not_found("commission")
    return c


def list_commissions(session: Session, engagement_id: int) -> list[Commission]:
    get_engagement(session, engagement_id)
    return list(
        session.exec(
            select(Commission)
            .where(Commission.engagement_id == engagement_id)
            .order_by(col(Commission.id))
        ).all()
    )


def draft_commission(
    session: Session, actor: User, engagement_id: int, data: CommissionCreate
) -> Commission:
    e = get_engagement(session, engagement_id)
    if e.status != EngagementStatus.active:
        raise _conflict("engagement_not_active")
    known = {t.id for t in list_targets(session, engagement_id)}
    unknown = sorted(set(data.allowlist) - known)
    if unknown:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"reason": "allowlist_targets_not_in_engagement", "target_ids": unknown},
        )
    c = Commission(
        engagement_id=engagement_id,
        drafted_by=actor.id,
        scope_json=data.scope,
        roe_text=data.roe_text,
        allowlist_json=sorted(set(data.allowlist)),
        channels_json=sorted({ch.value for ch in data.channels}),
        valid_from=data.valid_from,
        valid_to=data.valid_to,
    )
    session.add(c)
    session.flush()
    audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="commission.drafted",
        payload={
            "commission_id": c.id,
            "allowlist": c.allowlist_json,
            "channels": c.channels_json,
            "valid_from": c.valid_from.isoformat(),
            "valid_to": c.valid_to.isoformat(),
        },
    )
    session.commit()
    session.refresh(c)
    return c


def sign_commission(session: Session, actor: User, commission_id: int) -> Commission:
    c = get_commission(session, commission_id)
    if c.status != CommissionStatus.draft:
        raise _conflict("commission_not_draft")
    # Four-eyes / separation of duties: whoever signs must not be whoever drafted. A single
    # compromised account therefore cannot both author and authorize an operation. The attempt
    # is itself audited (THREAT_MODEL: insider / single-account takeover).
    if c.drafted_by is not None and actor.id == c.drafted_by:
        audit.record(
            session,
            engagement_id=c.engagement_id,
            actor_id=actor.id,
            module=MODULE,
            action="commission.sign_refused",
            payload={"commission_id": c.id, "reason": "four_eyes_required"},
        )
        session.commit()
        raise _conflict("four_eyes_required")
    c.signed_by = actor.id
    c.signed_at = utcnow()
    c.signature_hash = signing.sign(c, get_settings().signing_key)
    c.status = CommissionStatus.active
    session.add(c)
    audit.record(
        session,
        engagement_id=c.engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="commission.signed",
        payload={"commission_id": c.id, "signature_hash": c.signature_hash},
    )
    session.commit()
    session.refresh(c)
    return c


def set_kill_switch(session: Session, actor: User, commission_id: int, engaged: bool) -> Commission:
    c = get_commission(session, commission_id)
    if c.status != CommissionStatus.active:
        raise _conflict("commission_not_active")
    c.kill_switch_engaged = engaged
    session.add(c)
    audit.record(
        session,
        engagement_id=c.engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="commission.kill_switch." + ("engaged" if engaged else "released"),
        payload={"commission_id": c.id},
    )
    session.commit()
    session.refresh(c)
    return c


def revoke_commission(session: Session, actor: User, commission_id: int) -> Commission:
    c = get_commission(session, commission_id)
    if c.status == CommissionStatus.revoked:
        raise _conflict("commission_already_revoked")
    c.status = CommissionStatus.revoked
    session.add(c)
    audit.record(
        session,
        engagement_id=c.engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="commission.revoked",
        payload={"commission_id": c.id},
    )
    session.commit()
    session.refresh(c)
    return c


# --- audit views -----------------------------------------------------------


def audit_log(
    session: Session, engagement_id: int, limit: int | None = None, offset: int = 0
) -> list[AuditEventRead]:
    get_engagement(session, engagement_id)
    keys: dict[int, bytes | None] = {}
    return [
        AuditEventRead(
            id=ev.id or 0,
            engagement_id=ev.engagement_id,
            actor_id=ev.actor_id,
            module=ev.module,
            action=ev.action,
            payload=shred.reveal(session, ev.payload_json, keys),
            payload_hash=ev.payload_hash,
            prev_hash=ev.prev_hash,
            hash=ev.hash,
            created_at=ev.created_at,
        )
        for ev in audit.list_events(session, engagement_id, limit=limit, offset=offset)
    ]
