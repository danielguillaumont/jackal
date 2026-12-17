"""Remediation tracking: from "here are your findings" to "here is proof they are fixed".

A debrief lists findings; the client's question a month later is which of them are actually
closed. Each finding (keyed by its title, which is stable across debriefs) becomes a tracked
item. People can say a finding is in progress or fixed, but only **evidence** can verify it: a
re-sync recomputes every finding from the engagement's data, the latest Test Fire included, and
an item that is no longer raised moves to *verified*, naming what verified it. A verified item
that comes back is reopened.

Risk acceptance belongs to the client, not the red team: only a `client_observer` can accept a
finding's risk, with a reason and an expiry, after which it reopens.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import HTTPException
from sqlmodel import Session, col, select

from app.core import audit
from app.models.enums import Role
from app.models.remediation import RemediationItem
from app.models.user import User

MODULE = "debrief"
STATUSES = ("open", "in_progress", "fixed", "verified", "risk_accepted")
TEAM_STATUSES = {"open", "in_progress", "fixed"}
MAX_ACCEPTANCE_DAYS = 365
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


@dataclass
class Transition:
    key: str
    before: str
    after: str
    why: str


def items(session: Session, engagement_id: int) -> list[RemediationItem]:
    rows = list(
        session.exec(
            select(RemediationItem)
            .where(RemediationItem.engagement_id == engagement_id)
            .order_by(col(RemediationItem.id))
        )
    )
    rows.sort(key=lambda r: (r.status == "verified", SEVERITY_ORDER.get(r.severity, 9), r.id))
    return rows


def by_key(session: Session, engagement_id: int) -> dict[str, RemediationItem]:
    return {r.key: r for r in items(session, engagement_id)}


def sync(
    session: Session, actor: User | None, engagement_id: int, now: datetime, trigger: str
) -> list[Transition]:
    """Recompute every finding and move items by the evidence. Audited when anything moved."""
    from app.modules.debrief import builder

    content = builder.build(session, engagement_id, now, actor)
    raised = {f.title: f for f in content.findings if f.severity != "positive"}
    existing = by_key(session, engagement_id)
    moved: list[Transition] = []

    for title, finding in raised.items():
        row = existing.get(title)
        if row is None:
            row = RemediationItem(
                engagement_id=engagement_id,
                key=title,
                severity=finding.severity,
                first_raised_at=now,
                last_seen_at=now,
            )
            moved.append(Transition(title, "new", "open", trigger))
        else:
            row.severity = finding.severity
            row.last_seen_at = now
            if row.status == "verified":
                moved.append(Transition(title, "verified", "open", f"raised again by {trigger}"))
                row.status, row.verified_at, row.verified_by = "open", None, ""
            elif row.status == "risk_accepted" and (
                row.accepted_until is None or _aware(row.accepted_until) <= now  # type: ignore[operator]
            ):
                moved.append(Transition(title, "risk_accepted", "open", "risk acceptance expired"))
                row.status = "open"
        row.still_raised = True
        session.add(row)

    for title, row in existing.items():
        if title in raised:
            continue
        row.still_raised = False
        if row.status not in ("verified", "risk_accepted"):
            moved.append(
                Transition(title, row.status, "verified", f"no longer raised by {trigger}")
            )
            row.status = "verified"
            row.verified_at = now
            row.verified_by = trigger
        session.add(row)

    if moved:
        audit.record(
            session,
            engagement_id=engagement_id,
            actor_id=actor.id if actor else None,
            module=MODULE,
            action="remediation.synced",
            payload={
                "trigger": trigger,
                "transitions": [t.__dict__ for t in moved],
            },
        )
    session.commit()
    return moved


def update(
    session: Session,
    actor: User,
    item_id: int,
    *,
    status: str | None,
    owner: str | None,
    note: str | None,
    accepted_reason: str | None,
    accepted_until: datetime | None,
    now: datetime,
) -> RemediationItem:
    row = session.get(RemediationItem, item_id)
    if row is None:
        raise HTTPException(status_code=404, detail="remediation_item_not_found")
    from app.core import access

    access.assert_member(session, actor, row.engagement_id)
    before = row.status
    changes: dict[str, Any] = {}

    if actor.role == Role.client_observer:
        # The client may accept a risk, or take an acceptance back. Nothing else.
        if owner is not None or note is not None or status not in ("risk_accepted", "open"):
            raise HTTPException(status_code=403, detail="client_can_only_accept_risk")
        if status == "open" and row.status != "risk_accepted":
            raise HTTPException(status_code=409, detail="not_risk_accepted")
    elif status == "risk_accepted":
        raise HTTPException(status_code=403, detail="risk_acceptance_is_the_clients_decision")
    elif status is not None and row.status == "risk_accepted":
        raise HTTPException(status_code=409, detail="risk_accepted_by_the_client")
    elif status == "verified":
        raise HTTPException(status_code=422, detail="verified_needs_evidence_run_a_sync")
    elif status is not None and status not in TEAM_STATUSES:
        raise HTTPException(status_code=422, detail="unknown_status")

    if status == "risk_accepted":
        if not (accepted_reason or "").strip():
            raise HTTPException(status_code=422, detail="acceptance_reason_required")
        until = _aware(accepted_until)
        if until is None or until <= now or until > now + timedelta(days=MAX_ACCEPTANCE_DAYS):
            raise HTTPException(status_code=422, detail="acceptance_expiry_within_a_year")
        row.accepted_by = actor.id
        row.accepted_reason = accepted_reason.strip()  # type: ignore[union-attr]
        row.accepted_until = until
        changes.update(accepted_reason=row.accepted_reason, accepted_until=until.isoformat())
    elif status == "open" and row.status == "risk_accepted":
        row.accepted_by, row.accepted_reason, row.accepted_until = None, "", None
    if row.status == "verified" and status in TEAM_STATUSES:
        raise HTTPException(status_code=409, detail="already_verified")
    if status is not None:
        row.status = status
        changes["status"] = status
    if owner is not None:
        row.owner = owner.strip()[:120]
        changes["owner"] = row.owner
    if note is not None:
        row.note = note.strip()[:2000]
        changes["note_changed"] = True
    row.updated_at = now
    row.updated_by = actor.id
    session.add(row)
    audit.record(
        session,
        engagement_id=row.engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="remediation.updated",
        payload={"item_id": row.id, "finding": row.key, "from": before, **changes},
    )
    session.commit()
    session.refresh(row)
    return row


def describe(item: RemediationItem) -> str:
    """One line for the report: where this finding stands and who said so."""
    owner = f", owner {item.owner}" if item.owner else ""
    if item.status == "risk_accepted":
        until = _aware(item.accepted_until)
        return (
            f"risk accepted by the client until {until:%Y-%m-%d}: {item.accepted_reason}"
            if until
            else "risk accepted by the client"
        )
    if item.status == "fixed":
        return f"reported fixed{owner}; not yet verified (still raised by the latest evidence)"
    return {
        "open": f"open{owner}",
        "in_progress": f"in progress{owner}",
        "verified": f"verified fixed ({item.verified_by})",
    }.get(item.status, item.status)
