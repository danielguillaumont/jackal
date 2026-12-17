"""Stream an engagement's audit chain to the client's SIEM.

The audit chain proves what happened, but only to someone who asks Jackal. A client's SOC wants
the record in *their* SIEM, as it happens, where Jackal's operators cannot reach it afterwards.
Each sink is an HTTPS webhook:

* **Ordered, at-least-once.** A sink has a cursor (the last audit event id the receiver
  acknowledged with a 2xx). Each delivery sends the next batch in chain order; a failure leaves
  the cursor where it was and backs off exponentially. Receivers de-duplicate on `hash`.
* **Signed.** `X-Jackal-Signature: sha256=<hex HMAC-SHA256(secret, timestamp + "." + body)>`
  with `X-Jackal-Timestamp`, so a receiver can reject forgeries and replays.
* **Verifiable.** Every event carries `prev_hash` and `hash`, so the SIEM can check the chain
  links on its own, and notice a gap or a rewrite, without trusting Jackal.
* **Private.** Payloads are sent as stored: personal values stay encrypted under the engagement
  key (see `core.shred`), so the SIEM never holds data that disposal could not destroy.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

from fastapi import HTTPException
from sqlmodel import Session, col, select

from app.core import audit
from app.core.clock import utcnow
from app.core.config import get_settings
from app.models.audit import AuditEvent
from app.models.audit_sink import AuditSink
from app.models.user import User

MODULE = "commission"
FORMATS = ("json", "cef")
BATCH = 100
MAX_BACKOFF_SECONDS = 3600
SCHEMA = "jackal.audit-event/v1"

# (url, body, headers) -> HTTP status. Raises OSError when the receiver can't be reached.
Poster = Callable[[str, bytes, dict[str, str]], int]


def http_post(url: str, body: bytes, headers: dict[str, str]) -> int:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 (scheme checked)
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)


# --- validation -------------------------------------------------------------------------------


def check_url(url: str) -> str:
    """HTTPS only outside dev. Never cloud metadata or link-local addresses; loopback only in
    dev. Private ranges are allowed, because a SIEM collector usually lives on one."""
    parts = urlsplit(url.strip())
    dev = not get_settings().is_production()
    if parts.scheme not in (("https", "http") if dev else ("https",)):
        raise HTTPException(status_code=422, detail="sink_url_must_be_https")
    host = parts.hostname or ""
    if not host or parts.username or parts.password:
        raise HTTPException(status_code=422, detail="sink_url_invalid")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if host.lower() in ("metadata.google.internal",) or (ip is not None and ip.is_link_local):
        raise HTTPException(status_code=422, detail="sink_url_forbidden")
    if not dev and (host.lower() == "localhost" or (ip is not None and ip.is_loopback)):
        raise HTTPException(status_code=422, detail="sink_url_forbidden")
    return url.strip()


# --- management -------------------------------------------------------------------------------


def create(
    session: Session, actor: User, engagement_id: int, *, name: str, url: str, fmt: str
) -> tuple[AuditSink, str]:
    if fmt not in FORMATS:
        raise HTTPException(status_code=422, detail="unknown_format")
    secret = "whsec_" + secrets.token_urlsafe(32)
    sink = AuditSink(
        engagement_id=engagement_id,
        name=name.strip() or "SIEM",
        url=check_url(url),
        format=fmt,
        secret=secret,
        created_by=actor.id,
    )
    session.add(sink)
    session.flush()
    audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="sink.created",
        payload={"sink_id": sink.id, "name": sink.name, "host": urlsplit(sink.url).hostname},
    )
    session.commit()
    session.refresh(sink)
    return sink, secret


def remove(session: Session, actor: User, sink: AuditSink) -> None:
    sink.enabled = False
    session.add(sink)
    audit.record(
        session,
        engagement_id=sink.engagement_id,
        actor_id=actor.id,
        module=MODULE,
        action="sink.disabled",
        payload={"sink_id": sink.id, "delivered": sink.delivered, "cursor": sink.cursor},
    )
    session.commit()


def get(session: Session, sink_id: int) -> AuditSink:
    sink = session.get(AuditSink, sink_id)
    if sink is None:
        raise HTTPException(status_code=404, detail="sink_not_found")
    return sink


def for_engagement(session: Session, engagement_id: int) -> list[AuditSink]:
    return list(
        session.exec(
            select(AuditSink)
            .where(AuditSink.engagement_id == engagement_id)
            .order_by(col(AuditSink.id))
        )
    )


def pending(session: Session, sink: AuditSink) -> int:
    return len(
        session.exec(
            select(AuditEvent.id).where(
                AuditEvent.engagement_id == sink.engagement_id, col(AuditEvent.id) > sink.cursor
            )
        ).all()
    )


# --- encoding ---------------------------------------------------------------------------------


def event_record(ev: AuditEvent) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "id": ev.id,
        "engagement_id": ev.engagement_id,
        "actor_id": ev.actor_id,
        "module": ev.module,
        "action": ev.action,
        "payload": ev.payload_json,
        "payload_hash": ev.payload_hash,
        "prev_hash": ev.prev_hash,
        "hash": ev.hash,
        "created_at": ev.created_at.isoformat(),
    }


def _cef_escape(value: str, header: bool) -> str:
    value = value.replace("\\", "\\\\")
    if header:
        return value.replace("|", "\\|")
    return value.replace("=", "\\=").replace("\n", "\\n").replace("\r", "\\r")


def cef_line(ev: AuditEvent) -> str:
    """ArcSight CEF:0, one line per event. Severity 7 for refusals, 5 for disposal, else 3."""
    severity = 7 if ev.action == "gate.refused" else 5 if ev.action.startswith("engagement.") else 3
    header = [
        "CEF:0",
        "Jackal",
        "Jackal",
        "1",
        _cef_escape(ev.action, True),
        _cef_escape(f"{ev.module} {ev.action}", True),
        str(severity),
    ]
    ext = {
        "rt": str(int(ev.created_at.timestamp() * 1000)),
        "suser": str(ev.actor_id if ev.actor_id is not None else "system"),
        "cs1Label": "engagement",
        "cs1": str(ev.engagement_id),
        "cs2Label": "hash",
        "cs2": ev.hash,
        "cs3Label": "prevHash",
        "cs3": ev.prev_hash,
        "cs4Label": "payload",
        "cs4": json.dumps(ev.payload_json, sort_keys=True, separators=(",", ":")),
        "externalId": str(ev.id),
    }
    reason = ev.payload_json.get("reason") if isinstance(ev.payload_json, dict) else None
    if ev.action == "gate.refused" and reason:
        ext["reason"] = str(reason)
    tail = " ".join(f"{k}={_cef_escape(v, False)}" for k, v in ext.items())
    return "|".join(header) + "|" + tail


def encode(sink: AuditSink, events: list[AuditEvent]) -> tuple[bytes, str]:
    if sink.format == "cef":
        return ("\n".join(cef_line(e) for e in events) + "\n").encode("utf-8"), "text/plain"
    body = {"sink_id": sink.id, "events": [event_record(e) for e in events]}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8"), (
        "application/json"
    )


def sign(secret: str, timestamp: str, body: bytes) -> str:
    mac = hmac.new(secret.encode("utf-8"), timestamp.encode("ascii") + b"." + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


# --- delivery ---------------------------------------------------------------------------------


def deliver(
    session: Session, sink: AuditSink, post: Poster = http_post, *, force: bool = False
) -> dict[str, Any]:
    """Send everything pending to one sink, batch by batch, until it is caught up or a batch
    fails. Returns a summary. `force` ignores the backoff (a lead pressing "deliver now")."""
    now = utcnow()
    if not sink.enabled:
        return {"sent": 0, "status": "disabled"}
    if not force and sink.next_attempt_at is not None and _aware(sink.next_attempt_at) > now:
        return {"sent": 0, "status": "backing_off"}
    sent = 0
    while True:
        batch = list(
            session.exec(
                select(AuditEvent)
                .where(
                    AuditEvent.engagement_id == sink.engagement_id,
                    col(AuditEvent.id) > sink.cursor,
                )
                .order_by(col(AuditEvent.id))
                .limit(BATCH)
            )
        )
        if not batch:
            break
        body, ctype = encode(sink, batch)
        ts = str(int(time.time()))
        headers = {
            "Content-Type": ctype,
            "User-Agent": "Jackal-Audit-Stream/1",
            "X-Jackal-Delivery": uuid.uuid4().hex,
            "X-Jackal-Timestamp": ts,
            "X-Jackal-Signature": sign(sink.secret, ts, body),
        }
        try:
            status = post(sink.url, body, headers)
            error = "" if 200 <= status < 300 else f"receiver answered {status}"
        except OSError as exc:
            error = f"unreachable: {type(exc).__name__}"
        if error:
            sink.failures += 1
            sink.last_error = error
            backoff = min(MAX_BACKOFF_SECONDS, 2 ** min(sink.failures, 12))
            sink.next_attempt_at = now + timedelta(seconds=backoff)
            session.add(sink)
            session.commit()
            from app.core.observability import METRICS

            METRICS.inc("jackal_audit_stream_failures_total", {"sink": str(sink.id)})
            return {"sent": sent, "status": "failed", "error": error}
        last_id = batch[-1].id
        assert last_id is not None
        sink.cursor = last_id
        sink.delivered += len(batch)
        sink.failures = 0
        sink.last_error = ""
        sink.next_attempt_at = None
        sink.last_delivery_at = now
        session.add(sink)
        session.commit()
        sent += len(batch)
    return {"sent": sent, "status": "caught_up"}


def deliver_all(session: Session, post: Poster = http_post) -> list[dict[str, Any]]:
    """One pass over every enabled sink; what the streaming worker runs in a loop."""
    out = []
    for sink in session.exec(select(AuditSink).where(AuditSink.enabled == True)):  # noqa: E712
        out.append({"sink_id": sink.id, **deliver(session, sink, post)})
    return out


def _aware(value: Any) -> Any:
    from datetime import UTC

    return value if value.tzinfo else value.replace(tzinfo=UTC)
