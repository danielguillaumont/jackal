"""The Courier — bring a real phishing simulation's results into the engagement.

Norman never sends mail (BLOCKERS.md). Teams that phish for a living already deliver through
GoPhish or a commercial platform, so until now Jackal could only ever report on its own
simulation. The Courier imports what the delivery platform observed, as engagement events only:

    GoPhish "Email Sent"     -> sent        GoPhish "Clicked Link"   -> clicked
    GoPhish "Email Opened"   -> opened      GoPhish "Email Reported" -> reported
    GoPhish "Submitted Data" -> clicked     (the submission itself is never accepted — see below)

Accepted: GoPhish's campaign results JSON (``GET /api/campaigns/{id}/results``: ``results`` plus
``timeline``), the "raw events" CSV (``email,time,message,details``) and the results CSV
(``email,status,reported,send_date,modified_date,...``).

Safety, in the order the code applies it:

1. **No credential capture (CLAUDE.md §2.1).** An export whose "Submitted Data" rows carry a
   captured form payload is refused whole, before anything is stored, and the refusal is audited
   without the payload. Jackal does not become the vessel for someone else's capture. Strip the
   ``details`` column (the UI does this in the browser before upload) or run GoPhish with capture
   off. No ``details`` value of any other row is read.
2. **The gate.** Each row is matched to a campaign recipient by the target's email. A row for
   someone who is not a recipient is refused as ``out_of_scope_target``. Each matched event is
   checked against the commission *at the moment it happened*: it must fall inside an active,
   signed, un-killed commission that covers the target and the campaign's channel. Refused rows
   are counted by reason in the audit entry; nothing about them is stored.
3. **Audit.** One ``courier.imported`` entry per import: the input's SHA-256, counts per stage,
   refusals per reason.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException
from pydantic import BaseModel
from sqlmodel import Session

from app.core import audit
from app.core.clock import utcnow
from app.middleware.gate import evaluate
from app.models.campaign import Campaign, CampaignStatus, SimEvent, SimEventType
from app.models.engagement import Target
from app.models.enums import Channel
from app.models.user import User

MODULE = "norman"
MAX_ROWS = 100_000

STAGES: dict[str, SimEventType] = {
    "email sent": SimEventType.sent,
    "email opened": SimEventType.opened,
    "clicked link": SimEventType.clicked,
    "submitted data": SimEventType.clicked,
    "email reported": SimEventType.reported,
}
# The results CSV gives one row per recipient with the furthest stage reached.
_STATUS_LADDER = ["email sent", "email opened", "clicked link", "submitted data"]
_IGNORED = {"campaign created", "error", "scheduled", "sending", "queued", "success", "retrying"}


class CourierError(ValueError):
    """The upload could not be read as a supported results export."""


class CaptureRefused(ValueError):
    """The upload carries captured form data; it is refused whole (§2.1)."""


@dataclass
class Row:
    email: str
    stage: SimEventType
    at: datetime


@dataclass
class ParsedExport:
    rows: list[Row] = field(default_factory=list)
    format: str = ""
    ignored: int = 0
    submitted: int = 0  # "Submitted Data" rows, recorded as clicks


class ImportReport(BaseModel):
    campaign_id: int
    format: str
    input_sha256: str
    rows: int
    imported: dict[str, int]
    duplicates: int
    ignored: int
    submitted_as_clicked: int
    refused: dict[str, int]
    refused_emails: list[str]
    audit_event_id: int


_FRACTION = re.compile(r"\.(\d+)")


def _when(raw: Any) -> datetime:
    """GoPhish writes nanosecond fractions and offsets: 2026-11-30T09:00:01.123456789+01:00."""
    s = str(raw or "").strip().replace("Z", "+00:00")
    if not s:
        raise ValueError("empty time")
    s = _FRACTION.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), s, count=1)
    dt = datetime.fromisoformat(s)
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


def _captured(details: Any) -> bool:
    """True when a "Submitted Data" event carries a captured form payload (anything but rid)."""
    if details in (None, "", {}):
        return False
    if isinstance(details, str):
        try:
            details = json.loads(details)
        except ValueError:
            return True  # unparseable free text in a submission row: treat as captured
    if not isinstance(details, dict):
        return True
    payload = details.get("payload") or {}
    if not isinstance(payload, dict):
        return True
    return any(k != "rid" and v not in (None, "", []) for k, v in payload.items())


def _timeline_rows(events: list[Any], out: ParsedExport) -> None:
    for ev in events:
        if not isinstance(ev, dict):
            out.ignored += 1
            continue
        message = str(ev.get("message") or "").strip().lower()
        stage = STAGES.get(message)
        if stage is None:
            out.ignored += 1
            continue
        if message == "submitted data":
            if _captured(ev.get("details")):
                raise CaptureRefused("submitted_data_payload")
            out.submitted += 1
        email = str(ev.get("email") or "").strip().lower()
        if not email:
            out.ignored += 1
            continue
        try:
            at = _when(ev.get("time"))
        except ValueError:
            out.ignored += 1
            continue
        out.rows.append(Row(email, stage, at))


def _results_rows(results: list[Any], out: ParsedExport) -> None:
    for r in results:
        if not isinstance(r, dict):
            out.ignored += 1
            continue
        email = str(r.get("email") or "").strip().lower()
        status = str(r.get("status") or "").strip().lower()
        if not email or status in _IGNORED or status not in _STATUS_LADDER:
            out.ignored += 1
            continue
        try:
            sent_at = _when(r.get("send_date"))
            last_at = _when(r.get("modified_date") or r.get("send_date"))
        except ValueError:
            out.ignored += 1
            continue
        reached = _STATUS_LADDER[: _STATUS_LADDER.index(status) + 1]
        if status == "submitted data":
            out.submitted += 1
        for step in reached:
            at = sent_at if step == "email sent" else last_at
            stage = STAGES[step]
            if not any(x.email == email and x.stage == stage for x in out.rows):
                out.rows.append(Row(email, stage, at))
        if str(r.get("reported", "")).strip().lower() in ("true", "1", "yes"):
            out.rows.append(Row(email, SimEventType.reported, last_at))


def parse_export(data: bytes) -> ParsedExport:
    try:
        text = data.decode("utf-8-sig").strip()
    except UnicodeDecodeError as exc:
        raise CourierError("the upload is not UTF-8 text") from exc
    if not text:
        raise CourierError("the upload is empty")
    out = ParsedExport()
    if text[0] in "[{":
        try:
            doc = json.loads(text)
        except ValueError as exc:
            raise CourierError("not valid JSON") from exc
        if isinstance(doc, dict) and isinstance(doc.get("timeline"), list):
            out.format = "gophish:results-json"
            _timeline_rows(doc["timeline"], out)
        elif isinstance(doc, list):
            out.format = "gophish:timeline-json"
            _timeline_rows(doc, out)
        elif isinstance(doc, dict) and isinstance(doc.get("results"), list):
            out.format = "gophish:results-json"
            _results_rows(doc["results"], out)
        else:
            raise CourierError("JSON without a GoPhish 'timeline' or 'results' list")
    else:
        reader = csv.DictReader(io.StringIO(text))
        cols = {c.strip().lower() for c in reader.fieldnames or []}
        rows = [{(k or "").strip().lower(): v for k, v in row.items()} for row in reader]
        if {"email", "message", "time"} <= cols:
            out.format = "gophish:raw-events-csv"
            _timeline_rows(rows, out)
        elif {"email", "status"} <= cols:
            out.format = "gophish:results-csv"
            _results_rows(rows, out)
        else:
            raise CourierError("CSV is neither GoPhish raw events nor results")
    if len(out.rows) > MAX_ROWS:
        raise CourierError(f"more than {MAX_ROWS} events")
    if not out.rows:
        raise CourierError("no sent/opened/clicked/reported events found")
    return out


def _recipients_by_email(session: Session, c: Campaign) -> dict[str, tuple[str, Target]]:
    out: dict[str, tuple[str, Target]] = {}
    for r in c.recipients_json:
        tid = r.get("target_id")
        target = session.get(Target, tid) if tid is not None else None
        email = (
            str((target.attributes_json or {}).get("email") or "").strip().lower() if target else ""
        )
        if target is not None and email:
            out[email] = (r["ref"], target)
    return out


def import_results(session: Session, actor: User, campaign: Campaign, data: bytes) -> ImportReport:
    if campaign.channel != Channel.email:
        raise HTTPException(status_code=422, detail="courier_imports_email_campaigns_only")
    if campaign.status not in (CampaignStatus.draft, CampaignStatus.active):
        raise HTTPException(status_code=409, detail="campaign_not_open")
    digest = hashlib.sha256(data).hexdigest()
    try:
        parsed = parse_export(data)
    except CaptureRefused:
        # Audited without the payload; nothing is stored. (§2.1: Jackal accepts no captures.)
        audit.record(
            session,
            engagement_id=campaign.engagement_id,
            actor_id=actor.id,
            module=MODULE,
            action="courier.refused",
            payload={
                "campaign_id": campaign.id,
                "reason": "credential_capture_refused",
                "input_sha256": digest,
            },
        )
        session.commit()
        raise HTTPException(
            status_code=422,
            detail={
                "reason": "credential_capture_refused",
                "message": "The export contains captured form data on 'Submitted Data' rows. "
                "Jackal never accepts captured submissions: strip the details column or "
                "re-export with data capture off.",
            },
        ) from None
    except CourierError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None

    recipients = _recipients_by_email(session, campaign)
    assert campaign.id is not None
    existing = _existing(session, campaign.id)

    imported: Counter[str] = Counter()
    refused: Counter[str] = Counter()
    refused_emails: set[str] = set()
    duplicates = 0
    seen: set[tuple[str, SimEventType]] = set()
    sent_times: list[datetime] = []
    for row in sorted(parsed.rows, key=lambda r: r.at):
        hit = recipients.get(row.email)
        if hit is None:
            refused["out_of_scope_target"] += 1
            refused_emails.add(row.email)
            continue
        ref, target = hit
        decision = evaluate(session, target, campaign.channel, row.at)
        if not decision.allowed:
            assert decision.reason is not None
            refused[decision.reason.value] += 1
            continue
        key = (ref, row.stage)
        if key in existing or key in seen:
            duplicates += 1
            continue
        seen.add(key)
        session.add(
            SimEvent(
                campaign_id=campaign.id, recipient_ref=ref, event_type=row.stage, created_at=row.at
            )
        )
        imported[row.stage.value] += 1
        if row.stage == SimEventType.sent:
            sent_times.append(row.at)

    if not imported and not duplicates and refused:
        # Every row was refused: nothing is stored, the refusal is audited, the caller gets 403.
        session.rollback()
        audit.record(
            session,
            engagement_id=campaign.engagement_id,
            actor_id=actor.id,
            module=MODULE,
            action="courier.refused",
            payload={
                "campaign_id": campaign.id,
                "reason": "all_rows_refused",
                "refused": dict(refused),
                "input_sha256": digest,
            },
        )
        session.commit()
        raise HTTPException(
            status_code=403,
            detail={
                "reason": "all_rows_refused",
                "message": "No row is covered by the commission: "
                + ", ".join(f"{k} {v}" for k, v in sorted(refused.items())),
                "refused": dict(refused),
            },
        )
    if campaign.status == CampaignStatus.draft and imported:
        campaign.status = CampaignStatus.active
        campaign.launched_at = min(sent_times) if sent_times else utcnow()
        session.add(campaign)
    session.flush()
    ev = audit.record(
        session,
        engagement_id=campaign.engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="courier.imported",
        payload={
            "campaign_id": campaign.id,
            "format": parsed.format,
            "input_sha256": digest,
            "imported": dict(imported),
            "duplicates": duplicates,
            "refused": dict(refused),
            "submitted_as_clicked": parsed.submitted,
        },
    )
    session.commit()
    assert ev.id is not None
    return ImportReport(
        campaign_id=campaign.id,
        format=parsed.format,
        input_sha256=digest,
        rows=len(parsed.rows),
        imported={t.value: imported[t.value] for t in SimEventType},
        duplicates=duplicates,
        ignored=parsed.ignored,
        submitted_as_clicked=parsed.submitted,
        refused=dict(refused),
        refused_emails=sorted(refused_emails),
        audit_event_id=ev.id,
    )


def _existing(session: Session, campaign_id: int) -> set[tuple[str, SimEventType]]:
    from sqlmodel import select

    return {
        (e.recipient_ref, e.event_type)
        for e in session.exec(select(SimEvent).where(SimEvent.campaign_id == campaign_id)).all()
    }
