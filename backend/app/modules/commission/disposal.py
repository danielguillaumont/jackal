"""Engagement close-out: legal hold, scheduled disposal, and the sealed destruction certificate.

A regulated client asks two things when an engagement ends: *what did you keep about our people,
and can you prove you got rid of it?* Disposal answers both. Once an engagement is closed (and not
on legal hold) a lead destroys what was collected or recorded about real people:

* OSINT dossier items are deleted;
* targets keep their id and kind, but their name and attributes are removed;
* every personal string found anywhere else in the engagement's records (campaign recipients,
  emulated telemetry, drills, tabletop notes, ledger notes, Mirage results) is replaced;
* compiled debrief reports lose their content but keep their SHA-256, so a delivered copy can
  still be matched;
* the engagement's data key is destroyed, which makes the personal values the audit chain holds
  (encrypted, see `core.shred`) unreadable without editing one audit row.

The audit chain itself is never edited (safety invariant §2.5): it still verifies afterwards, and
the certificate records its head hash at disposal. What is kept, and why, is written into the
certificate as plainly as what is destroyed.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from fastapi import HTTPException, status
from sqlmodel import Session, col, select

from app.core import audit, seal, shred
from app.core.clock import utcnow
from app.core.config import get_settings
from app.core.hashing import canonical_json
from app.models.audit import AuditEvent
from app.models.campaign import Campaign, SimEvent
from app.models.debrief import DebriefReport
from app.models.disposal import Disposal
from app.models.dossier import DossierItem
from app.models.engagement import Engagement, Target
from app.models.enums import EngagementStatus
from app.models.killchain import ChainRun, Drill, SyntheticLogEvent
from app.models.ledger import LedgerEntry
from app.models.mirage import MirageRun
from app.models.tabletop import TabletopSession
from app.models.user import User

MODULE = "commission"
CERTIFICATE_KIND = "jackal.disposal-certificate"
REDACTED = "[disposed]"
# Shorter strings (initials, "yes", a two-letter country) would match innocent text.
MIN_SENSITIVE_LEN = 4

RETAINED = [
    {
        "what": "Audit chain entries",
        "why": "Append-only proof of what was authorized and done. Personal values in them were "
        "encrypted under the engagement key, which this disposal destroyed.",
    },
    {
        "what": "Commissions and their seals",
        "why": "Proof of authorization. They name target ids, not people.",
    },
    {
        "what": "Debrief report digests (SHA-256)",
        "why": "So a delivered report can still be matched; the content was destroyed.",
    },
    {
        "what": "Aggregate results (campaign stage counts, Test Fire summaries, ledger outcomes)",
        "why": "Counts and readiness only; no person can be identified from them.",
    },
]


@dataclass
class DisposalState:
    state: str  # open | closed | due | on_hold | disposed
    closed_at: datetime | None
    due_at: datetime | None
    legal_hold: bool
    legal_hold_reason: str
    disposal_id: int | None
    certificate_sha256: str | None


def _engagement(session: Session, engagement_id: int) -> Engagement:
    e = session.get(Engagement, engagement_id)
    if e is None:
        raise HTTPException(status_code=404, detail="engagement_not_found")
    return e


def _record(session: Session, engagement_id: int) -> Disposal | None:
    return session.exec(select(Disposal).where(Disposal.engagement_id == engagement_id)).first()


def _aware(value: datetime) -> datetime:
    from datetime import UTC

    return value if value.tzinfo else value.replace(tzinfo=UTC)


def state(session: Session, engagement_id: int, now: datetime | None = None) -> DisposalState:
    e = _engagement(session, engagement_id)
    rec = _record(session, engagement_id)
    now = now or utcnow()
    due = (
        _aware(e.closed_at) + timedelta(days=get_settings().dispose_after_days)
        if e.closed_at
        else None
    )
    if rec is not None:
        label = "disposed"
    elif e.status != EngagementStatus.closed:
        label = "open"
    elif e.legal_hold:
        label = "on_hold"
    elif due is not None and now >= due:
        label = "due"
    else:
        label = "closed"
    return DisposalState(
        state=label,
        closed_at=e.closed_at,
        due_at=due,
        legal_hold=e.legal_hold,
        legal_hold_reason=e.legal_hold_reason,
        disposal_id=rec.id if rec else None,
        certificate_sha256=rec.certificate_sha256 if rec else None,
    )


def set_legal_hold(
    session: Session, actor: User, engagement_id: int, *, hold: bool, reason: str = ""
) -> DisposalState:
    e = _engagement(session, engagement_id)
    if _record(session, engagement_id) is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="already_disposed")
    if hold and not reason.strip():
        raise HTTPException(status_code=422, detail="legal_hold_reason_required")
    e.legal_hold = hold
    e.legal_hold_reason = reason.strip() if hold else ""
    session.add(e)
    audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="disposal.hold_placed" if hold else "disposal.hold_released",
        payload={"reason": e.legal_hold_reason} if hold else {},
    )
    session.commit()
    return state(session, engagement_id)


# --- disposal ---------------------------------------------------------------------------------


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def _scrub(value: Any, sensitive: list[str]) -> tuple[Any, int]:
    """Replace every sensitive substring in a JSON value. Returns (value, replacements)."""
    if isinstance(value, str):
        count = 0
        for s in sensitive:
            if s in value:
                count += value.count(s)
                value = value.replace(s, REDACTED)
        return value, count
    if isinstance(value, dict):
        total = 0
        out: dict[str, Any] = {}
        for k, v in value.items():
            out[k], n = _scrub(v, sensitive)
            total += n
        return out, total
    if isinstance(value, list):
        items = [_scrub(v, sensitive) for v in value]
        return [v for v, _ in items], sum(n for _, n in items)
    return value, 0


def _pseudonym(key: bytes | None, value: str) -> str:
    """A stable pseudonym so stage counts per recipient still add up after disposal."""
    mac = hmac.new(key or b"jackal-disposal", value.encode("utf-8"), hashlib.sha256)
    return "recipient-" + mac.hexdigest()[:12]


def dispose(
    session: Session, actor: User, engagement_id: int, *, reason: str = "scheduled"
) -> Disposal:
    e = _engagement(session, engagement_id)
    if _record(session, engagement_id) is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="already_disposed")
    if e.status != EngagementStatus.closed:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="engagement_not_closed")
    if e.legal_hold:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="legal_hold")

    targets = list(session.exec(select(Target).where(Target.engagement_id == engagement_id)))
    target_ids = [t.id for t in targets]
    dossier = (
        list(session.exec(select(DossierItem).where(col(DossierItem.target_id).in_(target_ids))))
        if target_ids
        else []
    )
    campaigns = list(session.exec(select(Campaign).where(Campaign.engagement_id == engagement_id)))
    sim_events = (
        list(
            session.exec(
                select(SimEvent).where(col(SimEvent.campaign_id).in_([c.id for c in campaigns]))
            )
        )
        if campaigns
        else []
    )

    # Everything that identifies a real person, gathered before anything is changed.
    raw: set[str] = set()
    for t in targets:
        raw.add(t.name)
        raw.update(_strings(t.attributes_json))
    for c in campaigns:
        for r in c.recipients_json:
            raw.update(str(r.get(k, "")) for k in ("name", "email", "ref") if r.get(k))
    raw.update(ev.recipient_ref for ev in sim_events)
    raw.update(item.value for item in dossier)
    raw.discard(e.client_name)  # the client organisation is not personal data
    sensitive = sorted((s for s in raw if len(s) >= MIN_SENSITIVE_LEN), key=len, reverse=True)

    # A digest of exactly what is destroyed, so the certificate commits to it.
    inventory = sorted(
        [{"t": "dossier", "id": d.id, "h": _h(d.value)} for d in dossier]
        + [
            {"t": "target", "id": t.id, "h": _h(canonical_json([t.name, t.attributes_json]))}
            for t in targets
        ]
        + [{"t": "sim_event", "id": s.id, "h": _h(s.recipient_ref)} for s in sim_events],
        key=lambda r: (str(r["t"]), int(r["id"] or 0)),
    )
    key = shred.engagement_key(session, engagement_id)
    counts: dict[str, int] = {
        "dossier_items_deleted": len(dossier),
        "targets_redacted": len(targets),
        "recipient_refs_pseudonymised": 0,
        "strings_replaced": 0,
        "debrief_reports_destroyed": 0,
    }

    for d in dossier:
        session.delete(d)
    for t in targets:
        t.name = f"Disposed target #{t.id}"
        t.attributes_json = {}
        session.add(t)
    for ev in sim_events:
        ev.recipient_ref = _pseudonym(key, ev.recipient_ref)
        session.add(ev)
        counts["recipient_refs_pseudonymised"] += 1
    for c in campaigns:
        c.recipients_json = [
            {
                **{k: v for k, v in r.items() if k not in ("name", "email")},
                "ref": _pseudonym(key, str(r.get("ref", ""))),
                "name": REDACTED,
            }
            for r in c.recipients_json
        ]
        c.vishing_script_json, n = _scrub(c.vishing_script_json, sensitive)
        counts["strings_replaced"] += n
        session.add(c)

    def scrub_rows(rows: list[Any], fields: tuple[str, ...]) -> None:
        for row in rows:
            for f in fields:
                new, n = _scrub(getattr(row, f), sensitive)
                if n:
                    setattr(row, f, new)
                    counts["strings_replaced"] += n
                    session.add(row)

    by_engagement = lambda model: list(  # noqa: E731
        session.exec(select(model).where(model.engagement_id == engagement_id))
    )
    scrub_rows(by_engagement(SyntheticLogEvent), ("event_json",))
    scrub_rows(by_engagement(ChainRun), ("stages_json",))
    scrub_rows(by_engagement(Drill), ("answers_json", "score_json"))
    scrub_rows(by_engagement(MirageRun), ("results_json",))
    scrub_rows(by_engagement(TabletopSession), ("facts_json", "answers_json"))
    scrub_rows(by_engagement(LedgerEntry), ("notes", "source"))

    for report in by_engagement(DebriefReport):
        report.markdown = REDACTED
        report.report_json = {"destroyed_at_disposal": True, "sha256": report.sha256}
        session.add(report)
        counts["debrief_reports_destroyed"] += 1

    key_existed = shred.destroy(session, engagement_id)

    # Audit entries written before personal values were encrypted can't be edited; say so.
    legacy = [
        ev.id
        for ev in session.exec(select(AuditEvent).where(AuditEvent.engagement_id == engagement_id))
        if any(s in canonical_json(ev.payload_json) for s in sensitive)
    ]
    chain = audit.verify_chain(session, engagement_id)
    head = audit.last_hash(session, engagement_id)
    now = utcnow()
    certificate = seal.seal(
        {
            "kind": CERTIFICATE_KIND,
            "version": 1,
            "engagement": {"id": e.id, "name": e.name, "client_name": e.client_name},
            "closed_at": _aware(e.closed_at).isoformat() if e.closed_at else None,
            "disposed_at": now.isoformat(),
            "disposed_by": {"id": actor.id, "email": actor.email},
            "reason": reason,
            "destroyed": counts,
            "destroyed_inventory_sha256": _h(canonical_json(inventory)),
            "engagement_key_destroyed": key_existed,
            "retained": RETAINED,
            "audit_chain": {
                "valid": chain.valid,
                "events": chain.events_checked,
                "head_hash": head,
                "legacy_plaintext_entries": legacy,
            },
        }
    )
    cert_sha = _h(canonical_json(certificate))
    rec = Disposal(
        engagement_id=engagement_id,
        disposed_by=actor.id,
        disposed_at=now,
        certificate_json=certificate,
        certificate_sha256=cert_sha,
    )
    session.add(rec)
    audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="engagement.disposed",
        payload={"certificate_sha256": cert_sha, "reason": reason, **counts},
    )
    session.commit()
    session.refresh(rec)
    return rec


def _h(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def due(session: Session, now: datetime | None = None) -> list[int]:
    """Closed engagements past their disposal date, not on hold and not yet disposed."""
    now = now or utcnow()
    out = []
    for e in session.exec(select(Engagement).where(Engagement.status == EngagementStatus.closed)):
        assert e.id is not None
        if state(session, e.id, now).state == "due":
            out.append(e.id)
    return out


def certificate(session: Session, engagement_id: int) -> dict[str, Any] | None:
    rec = _record(session, engagement_id)
    return dict(rec.certificate_json) if rec else None
