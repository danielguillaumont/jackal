"""The synthetic Entra ID / M365 events (`fixtures/synthetic_signin_events.json`).

These are fictional, Mordor-style records (greyholdings.example users, RFC 5737 documentation
IPs, placeholder ASNs). Jackal never reads a real tenant: this file is the only source of the
emulated chains' "logs". (A client's own exported logs are evaluated by The Test Fire, in memory,
and never enter this store.)
Fixture metadata (`_label`, `_detection_id`) is kept beside each event for tests and display, and
stripped from the event body the detections evaluate.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.core.config import get_settings

EVENTS_SCHEMA = "jackal.synthetic_signin_events.v1"
LOG_TABLES = ("AADNonInteractiveUserSignInLogs", "SigninLogs", "AADUserRiskEvents", "AuditLogs")


@dataclass(frozen=True)
class FixtureEvent:
    key: str  # stable id: "<table>#<index>"
    table: str
    label: str  # positive | negative
    detection_id: str | None
    body: dict[str, Any] = field(hash=False)

    @property
    def time_generated(self) -> str:
        return str(self.body.get("TimeGenerated", ""))


class LogStoreError(ValueError):
    pass


def parse(raw: dict[str, Any]) -> list[FixtureEvent]:
    if raw.get("schema") != EVENTS_SCHEMA:
        raise LogStoreError(f"expected schema {EVENTS_SCHEMA!r}, got {raw.get('schema')!r}")
    out: list[FixtureEvent] = []
    for table in LOG_TABLES:
        for i, ev in enumerate(raw.get(table, [])):
            label = ev.get("_label")
            if label not in ("positive", "negative"):
                raise LogStoreError(f"{table}#{i}: _label must be positive|negative")
            out.append(
                FixtureEvent(
                    key=f"{table}#{i}",
                    table=table,
                    label=label,
                    detection_id=ev.get("_detection_id"),
                    body={k: v for k, v in ev.items() if not k.startswith("_")},
                )
            )
    return out


def events_path() -> Path:
    return get_settings().fixtures_dir / "synthetic_signin_events.json"


@lru_cache(maxsize=4)
def _load(path: str, mtime: float) -> tuple[FixtureEvent, ...]:
    return tuple(parse(json.loads(Path(path).read_text(encoding="utf-8"))))


def load_events(path: Path | None = None) -> tuple[FixtureEvent, ...]:
    p = path or events_path()
    if not p.exists():
        raise LogStoreError(f"synthetic events not found at {p}")
    return _load(str(p), p.stat().st_mtime)


def baseline() -> list[FixtureEvent]:
    """Benign events that exist in the 'tenant' before any chain runs."""
    return [e for e in load_events() if e.label == "negative"]


def for_detections(detection_ids: list[str]) -> list[FixtureEvent]:
    """The synthetic events an emulated stage emits: the positives for its detections."""
    wanted = set(detection_ids)
    return [e for e in load_events() if e.label == "positive" and e.detection_id in wanted]
