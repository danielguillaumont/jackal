"""The Approach: gated OSINT collection into a cited, expiring per-target dossier."""

from __future__ import annotations

import re
from datetime import datetime, timedelta

from sqlmodel import Session, col, select

from app.connectors import nmap
from app.connectors.base import OsintConnector, TargetRef
from app.core import audit
from app.core.config import get_settings
from app.middleware.gate import GatePass
from app.models.dossier import DossierItem
from app.models.engagement import Target
from app.models.user import User
from app.modules.approach.schemas import (
    AttackSurfaceRead,
    CategoryScoreRead,
    CollectionResult,
    DossierItemRead,
    DossierRead,
    SurfaceHost,
    SurfaceNote,
    SurfacePort,
    SurfaceScoreRead,
    SweepResult,
    TargetSurfaceSummary,
)
from app.modules.approach.scoring import category_of, surface_score
from app.modules.commission import service as commission

MODULE = "approach"


def _items(session: Session, target_id: int) -> list[DossierItem]:
    return list(
        session.exec(
            select(DossierItem)
            .where(DossierItem.target_id == target_id)
            .order_by(col(DossierItem.confidence).desc())
        ).all()
    )


def _to_read(i: DossierItem) -> DossierItemRead:
    assert i.id is not None
    return DossierItemRead(
        id=i.id,
        target_id=i.target_id,
        source=i.source,
        data_type=i.data_type,
        category=category_of(i.data_type),
        value=i.value,
        confidence=i.confidence,
        citation=i.citation,
        collected_at=i.collected_at,
        expires_at=i.expires_at,
    )


def _surface(items: list[DossierItem]) -> SurfaceScoreRead:
    s = surface_score((i.data_type, i.confidence) for i in items)
    return SurfaceScoreRead(
        score=s.score,
        categories=[
            CategoryScoreRead(
                category=c.category, weight=c.weight, exposure=c.exposure, findings=c.findings
            )
            for c in s.categories
        ],
    )


def dossier(session: Session, target_id: int) -> DossierRead:
    target = commission.get_target(session, target_id)
    items = _items(session, target_id)
    return DossierRead(
        target_id=target_id,
        target_name=target.name,
        items=[_to_read(i) for i in items],
        surface=_surface(items),
    )


def collect(session: Session, gate: GatePass, connector: OsintConnector) -> CollectionResult:
    """Run the connector for an authorized target and merge findings into its dossier.

    Re-collecting the same (source, data_type, value) refreshes its timestamps instead of
    duplicating it. Every collected item carries its citation and a retention deadline.
    """
    target: Target = gate.target
    assert target.id is not None
    ref = TargetRef(
        target_id=target.id,
        name=target.name,
        kind=target.kind.value,
        org=target.org,
        attributes=dict(target.attributes_json),
    )
    findings = connector.collect(ref)
    expires = gate.now + timedelta(days=get_settings().dossier_retention_days)
    existing = {(i.source, i.data_type, i.value): i for i in _items(session, target.id)}

    added = refreshed = 0
    for f in findings:
        current = existing.get((f.source, f.data_type, f.value))
        if current is not None:
            current.collected_at = gate.now
            current.expires_at = expires
            current.confidence = f.confidence
            session.add(current)
            refreshed += 1
            continue
        session.add(
            DossierItem(
                target_id=target.id,
                source=f.source,
                data_type=f.data_type,
                value=f.value,
                confidence=f.confidence,
                citation=f.citation,
                collected_at=gate.now,
                expires_at=expires,
            )
        )
        added += 1
    session.flush()

    ev = gate.audit(
        session,
        module=MODULE,
        action="osint.collect",
        payload={
            "connector": connector.name,
            "items_added": added,
            "items_refreshed": refreshed,
            "retention_until": expires.isoformat(),
        },
    )
    session.commit()
    assert ev.id is not None
    return CollectionResult(
        target_id=target.id,
        connector=connector.name,
        items_added=added,
        items_refreshed=refreshed,
        audit_event_id=ev.id,
        dossier=dossier(session, target.id),
    )


_DETECTION_REF = re.compile(r"\bdet-[a-z0-9-]+")


def attack_surface(session: Session, target_id: int) -> AttackSurfaceRead:
    """Group the target's collected Nmap findings by host. Built from the dossier only, so it
    shows exactly what a gated collection gathered and expires with it."""
    target = commission.get_target(session, target_id)
    items = [i for i in _items(session, target_id) if i.source == nmap.SOURCE]
    hosts: dict[str, SurfaceHost] = {}
    notes: list[SurfaceNote] = []
    for i in sorted(items, key=lambda i: i.value):
        if i.data_type == nmap.SERVICE:
            parsed = nmap.parse_service_value(i.value)
            if parsed is None:
                continue
            h, p = parsed
            host = hosts.setdefault(h.ip, SurfaceHost(ip=h.ip, hostname=h.hostname, ports=[]))
            host.ports.append(
                SurfacePort(port=p.port, service=p.service, state=p.state, note=p.note)
            )
        elif i.data_type == nmap.NOTE:
            notes.append(SurfaceNote(text=i.value, detections=_DETECTION_REF.findall(i.value)))
    for host in hosts.values():
        host.ports.sort(key=lambda p: p.port)
    return AttackSurfaceRead(
        target_id=target_id,
        target_name=target.name,
        source=nmap.SOURCE,
        hosts=sorted(hosts.values(), key=lambda h: h.ip),
        notes=notes,
        collected_at=max((i.collected_at for i in items), default=None),
    )


def engagement_summary(session: Session, engagement_id: int) -> list[TargetSurfaceSummary]:
    out = []
    for t in commission.list_targets(session, engagement_id):
        assert t.id is not None
        items = _items(session, t.id)
        out.append(
            TargetSurfaceSummary(
                target_id=t.id,
                target_name=t.name,
                items=len(items),
                score=_surface(items).score,
                next_expiry=min((i.expires_at for i in items), default=None),
            )
        )
    return out


def retention_sweep(
    session: Session, actor: User, engagement_id: int, now: datetime
) -> SweepResult:
    """Purge dossier items past their retention deadline (data minimization). Audited."""
    target_ids = [t.id for t in commission.list_targets(session, engagement_id)]
    expired = session.exec(
        select(DossierItem).where(
            col(DossierItem.target_id).in_(target_ids), DossierItem.expires_at <= now
        )
    ).all()
    for item in expired:
        session.delete(item)
    ev = audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="dossier.retention_sweep",
        payload={"purged": len(expired), "as_of": now.isoformat()},
    )
    session.commit()
    assert ev.id is not None
    return SweepResult(purged=len(expired), audit_event_id=ev.id)
