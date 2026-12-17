"""The authorization gate — Jackal's spine (CLAUDE.md §7).

Every state-changing operational action (OSINT collection, pretext generation against a target,
campaign launch/advance) calls `authorize()` — directly, or via the `gated()` dependency for
routes keyed by a target path parameter. The gate resolves the target's engagement and looks for
an active, signed, un-killed Commission whose window contains "now", whose allowlist contains the
target, and whose channels include the requested channel.

On refusal the decision is written to the audit chain and a `GateRefused` is raised, which the
app turns into a 403 with a machine-readable reason. On pass the caller receives a `GatePass`,
performs the operation, and records it with `GatePass.audit()` in the same transaction.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse
from sqlmodel import Session, select

from app.core import audit
from app.core.clock import get_now
from app.core.config import get_settings
from app.core.db import get_session
from app.core.observability import METRICS
from app.core.rbac import writer
from app.models.audit import AuditEvent
from app.models.engagement import Commission, Engagement, Target
from app.models.enums import Channel, CommissionStatus, EngagementStatus
from app.models.user import User
from app.modules.commission.signing import signature_valid


class RefusalReason(StrEnum):
    no_active_commission = "no_active_commission"
    out_of_scope_target = "out_of_scope_target"
    channel_not_authorized = "channel_not_authorized"
    window_expired = "window_expired"
    kill_switch = "kill_switch"
    # Mode-specific refusals raised after the commission check passed (M9):
    non_fictional_target = "non_fictional_target"  # Sniper: subject not provably fictional
    unsupported_target = "unsupported_target"  # Mirage: not a bundled AI-agent target


class GateRefused(Exception):
    def __init__(
        self,
        reason: RefusalReason,
        message: str,
        *,
        target_id: int,
        channel: Channel,
        action: str,
        audit_event_id: int | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.target_id = target_id
        self.channel = channel
        self.action = action
        self.audit_event_id = audit_event_id

    def as_detail(self) -> dict[str, Any]:
        return {
            "reason": self.reason.value,
            "message": self.message,
            "target_id": self.target_id,
            "channel": self.channel.value,
            "action": self.action,
            "audit_event_id": self.audit_event_id,
        }


@dataclass
class GateDecision:
    allowed: bool
    reason: RefusalReason | None
    message: str
    commission: Commission | None = None


@dataclass
class GatePass:
    """Proof that the gate allowed an action. Use `audit()` to record the completed operation."""

    commission: Commission
    target: Target
    channel: Channel
    actor: User
    now: datetime

    def audit(
        self, session: Session, *, module: str, action: str, payload: dict[str, Any] | None = None
    ) -> AuditEvent:
        body = {
            "commission_id": self.commission.id,
            "target_id": self.target.id,
            "channel": self.channel.value,
            **(payload or {}),
        }
        return audit.record(
            session,
            engagement_id=self.target.engagement_id,
            actor_id=self.actor.id,
            module=module,
            action=action,
            payload=body,
        )


def evaluate(session: Session, target: Target, channel: Channel, now: datetime) -> GateDecision:
    """Pure decision: which Commission (if any) covers (target, channel, now), and why not."""
    engagement = session.get(Engagement, target.engagement_id)
    if engagement is None or engagement.status != EngagementStatus.active:
        return GateDecision(False, RefusalReason.no_active_commission, "engagement is not active")

    key = get_settings().signing_key
    active = [
        c
        for c in session.exec(
            select(Commission).where(
                Commission.engagement_id == target.engagement_id,
                Commission.status == CommissionStatus.active,
            )
        ).all()
        if signature_valid(c, key)
    ]
    if not active:
        return GateDecision(
            False, RefusalReason.no_active_commission, "no active, validly signed commission"
        )

    live = [c for c in active if not c.kill_switch_engaged]
    if not live:
        return GateDecision(False, RefusalReason.kill_switch, "kill switch engaged by the lead")

    in_window = [c for c in live if c.valid_from <= now <= c.valid_to]
    if not in_window:
        return GateDecision(
            False, RefusalReason.window_expired, "outside every commission's authorized window"
        )

    covering = [c for c in in_window if target.id in c.allowlist_json]
    if not covering:
        return GateDecision(
            False,
            RefusalReason.out_of_scope_target,
            f"target '{target.name}' is not on any commission allowlist",
        )

    for c in covering:
        if channel.value in c.channels_json:
            return GateDecision(True, None, "authorized", c)
    return GateDecision(
        False,
        RefusalReason.channel_not_authorized,
        f"channel '{channel.value}' is not authorized for this target",
    )


def authorize(
    session: Session,
    *,
    target_id: int,
    channel: Channel,
    actor: User,
    module: str,
    action: str,
    now: datetime,
) -> GatePass:
    """Allow or refuse an operational action. Refusals are audited and raise `GateRefused`."""
    target = session.get(Target, target_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="target_not_found")

    # Per-engagement entitlement (SECURITY_REVIEW §2): an operator may only act on targets of an
    # engagement they belong to, independent of commission coverage.
    from app.core import access

    access.assert_member(session, actor, target.engagement_id)

    decision = evaluate(session, target, channel, now)
    if decision.allowed and decision.commission is not None:
        return GatePass(decision.commission, target, channel, actor, now)

    assert decision.reason is not None
    raise refuse(
        session,
        target,
        channel=channel,
        actor=actor,
        module=module,
        action=action,
        reason=decision.reason,
        message=decision.message,
    )


def refuse(
    session: Session,
    target: Target,
    *,
    channel: Channel,
    actor: User,
    module: str,
    action: str,
    reason: RefusalReason,
    message: str,
) -> GateRefused:
    """Audit a refusal and return the exception to raise. Shared by the gate and by modes
    (Sniper, Mirage) that add a check of their own after the commission check passed."""
    ev = audit.record(
        session,
        engagement_id=target.engagement_id,
        actor_id=actor.id,
        module=module,
        action="gate.refused",
        payload={
            "requested_action": action,
            "target_id": target.id,
            "channel": channel.value,
            "reason": reason.value,
            "message": message,
        },
        commit=True,
    )
    return GateRefused(
        reason,
        message,
        target_id=target.id or 0,
        channel=channel,
        action=action,
        audit_event_id=ev.id,
    )


def gated(channel: Channel, *, module: str, action: str) -> Callable[..., GatePass]:
    """Dependency for routes with a `{target_id}` path parameter and a fixed channel."""

    def _dep(
        target_id: int,
        user: User = Depends(writer),
        session: Session = Depends(get_session),
        now: datetime = Depends(get_now),
    ) -> GatePass:
        return authorize(
            session,
            target_id=target_id,
            channel=channel,
            actor=user,
            module=module,
            action=action,
            now=now,
        )

    return _dep


# Marker placed in an operational route's OpenAPI extras. The invariant tests use it to make
# sure every operational route has gate + audit coverage.
OPERATIONAL: dict[str, Any] = {"x-jackal-operational": True}


def install_gate_handler(app: FastAPI) -> None:
    @app.exception_handler(GateRefused)
    async def _handle(_request: Request, exc: GateRefused) -> JSONResponse:
        METRICS.inc("jackal_gate_refusals_total", {"reason": exc.reason.value})
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN, content={"detail": exc.as_detail()}
        )
