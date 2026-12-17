"""The Debrief: compile, snapshot, audit and export the client report."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime

from fastapi import HTTPException
from sqlmodel import Session, col, select

from app.core import audit
from app.models.debrief import DebriefReport
from app.models.user import User
from app.modules.debrief import builder, markdown, pdf, remediation
from app.modules.debrief.schemas import (
    AUDIENCES,
    Audience,
    DebriefContent,
    DebriefRead,
    DebriefSummary,
)

MODULE = "debrief"


def _content(r: DebriefReport) -> DebriefContent:
    return DebriefContent.model_validate(r.report_json)


def to_summary(r: DebriefReport) -> DebriefSummary:
    assert r.id is not None
    content = _content(r)
    return DebriefSummary(
        id=r.id,
        engagement_id=r.engagement_id,
        generated_at=r.generated_at,
        generated_by=content.generated_by,
        sha256=r.sha256,
        findings=len(content.findings),
    )


def variant_markdown(r: DebriefReport, audience: Audience) -> str:
    """The stored canonical Markdown for `technical`; other audiences re-render deterministically
    from the snapshot's content, so their hashes match those recorded at generation time."""
    return r.markdown if audience == "technical" else markdown.render(_content(r), audience)


def variant_hashes(r: DebriefReport) -> dict[str, str]:
    return {a: _sha(variant_markdown(r, a)) for a in AUDIENCES}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def to_read(r: DebriefReport) -> DebriefRead:
    return DebriefRead(
        **to_summary(r).model_dump(),
        report=_content(r),
        markdown=r.markdown,
        variants=variant_hashes(r),
    )


def generate(session: Session, actor: User, engagement_id: int, now: datetime) -> DebriefReport:
    """Compile the report, store an immutable snapshot, and record its digest in the audit chain."""
    # Bring the remediation tracker up to date first, then show each finding's status.
    remediation.sync(session, actor, engagement_id, now, trigger="debrief compile")
    content = builder.build(session, engagement_id, now, actor)
    tracked = remediation.by_key(session, engagement_id)
    for f in content.findings:
        item = tracked.get(f.title)
        if item is not None:
            f.status = item.status
            f.status_note = remediation.describe(item)
    md = markdown.render(content, "technical")
    digest = _sha(md)
    row = DebriefReport(
        engagement_id=engagement_id,
        generated_by=actor.id,
        generated_at=now,
        report_json=content.model_dump(mode="json"),
        markdown=md,
        sha256=digest,
    )
    session.add(row)
    session.flush()
    audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="debrief.generated",
        payload={
            "debrief_id": row.id,
            "sha256": digest,
            "variants": {a: _sha(markdown.render(content, a)) for a in AUDIENCES},
            "findings": len(content.findings),
        },
    )
    session.commit()
    session.refresh(row)
    return row


def get(session: Session, debrief_id: int) -> DebriefReport:
    r = session.get(DebriefReport, debrief_id)
    if r is None:
        raise HTTPException(status_code=404, detail="debrief_not_found")
    return r


def list_for(session: Session, engagement_id: int) -> list[DebriefReport]:
    return list(
        session.exec(
            select(DebriefReport)
            .where(DebriefReport.engagement_id == engagement_id)
            .order_by(col(DebriefReport.id).desc())
        ).all()
    )


def export_pdf(r: DebriefReport, audience: Audience = "technical") -> bytes:
    return pdf.render(_content(r), audience)


def filename(r: DebriefReport, ext: str, audience: Audience = "technical") -> str:
    name = re.sub(r"[^A-Za-z0-9]+", "-", _content(r).engagement.name).strip("-").lower()
    return f"jackal-debrief-{name or 'engagement'}-{r.id}-{audience}.{ext}"
