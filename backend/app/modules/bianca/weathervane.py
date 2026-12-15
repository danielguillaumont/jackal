"""The Weathervane — an engagement's coverage against the live threat landscape.

Coverage (the ATT&CK heatmap) answers "what did we exercise?". The Weathervane answers the
sharper question a client asks: "of what is actually happening in the wild right now, what did
this engagement rehearse, and where are we blind?"

It reads a curated, offline snapshot of the current social-engineering threat landscape
(`fixtures/threat_landscape.json`) and cross-references each item against this engagement:

* **exercised** — the mapped technique was exercised in this engagement (or, for the AI-agent
  dimension, the assistant was tested with Mirage);
* **ready** — Jackal carries detection/awareness content for it, but this engagement did not
  exercise it;
* **gap** — neither: the landscape item is not covered by Jackal's content at all.

A headline figure weights each item by prevalence (high=3, medium=2, low=1) so a miss on a
high-prevalence, rising technique counts for more than a miss on a declining one.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from pydantic import BaseModel
from sqlmodel import Session

from app.core.config import get_settings
from app.modules.bianca import service as bianca
from app.modules.mirage import service as mirage

SCHEMA = "jackal.threat_landscape.v1"
PREVALENCE_WEIGHT = {"high": 3, "medium": 2, "low": 1}
STATUS_ORDER = {"gap": 0, "ready": 1, "exercised": 2}


class LandscapeItem(BaseModel):
    id: str
    name: str
    category: str
    trend: str  # rising | steady | declining
    prevalence: str  # high | medium | low
    why_now: str
    technique: str | None = None
    dimension: str | None = None  # e.g. "ai_assistant" for items Jackal exercises via Mirage


class WeathervaneRow(BaseModel):
    item: LandscapeItem
    status: str  # exercised | ready | gap
    detail: str


class Weathervane(BaseModel):
    engagement_id: int
    updated: str
    rows: list[WeathervaneRow]
    coverage_weighted: float  # 0..1, prevalence-weighted share exercised
    exercised: int
    ready: int
    gaps: int
    top_gap: str | None  # the most pressing unexercised item, by prevalence then trend


def _path() -> Path:
    return get_settings().fixtures_dir / "threat_landscape.json"


@lru_cache(maxsize=2)
def _load(path: str, mtime: float) -> tuple[str, list[LandscapeItem]]:
    raw = json.loads(Path(path).read_text("utf-8"))
    if raw.get("schema") != SCHEMA:
        raise ValueError(f"expected schema {SCHEMA!r}")
    items = [LandscapeItem.model_validate(i) for i in raw.get("items", [])]
    for i in items:
        if not (i.technique or i.dimension):
            raise ValueError(f"landscape item {i.id!r} has neither a technique nor a dimension")
        if i.prevalence not in PREVALENCE_WEIGHT:
            raise ValueError(f"landscape item {i.id!r} has bad prevalence {i.prevalence!r}")
    return raw.get("updated", ""), items


def landscape() -> tuple[str, list[LandscapeItem]]:
    p = _path()
    return _load(str(p), p.stat().st_mtime)


_TREND_RANK = {"rising": 0, "steady": 1, "declining": 2}


def build(session: Session, engagement_id: int) -> Weathervane:
    updated, items = landscape()
    cover = bianca.coverage(session, engagement_id)
    exercised_t = {c.technique for c in cover.cells if c.exercised}
    known_t = {c.technique for c in cover.cells}
    ai_tested = len(mirage.list_runs(session, engagement_id)) > 0

    rows: list[WeathervaneRow] = []
    for item in items:
        if item.dimension == "ai_assistant":
            if ai_tested:
                status, detail = "exercised", "Exercised: the assistant was probed with Mirage."
            else:
                status, detail = (
                    "ready",
                    "Jackal tests this with Mirage, but no run was recorded this engagement.",
                )
        elif item.technique in exercised_t:
            status, detail = "exercised", f"Exercised this engagement ({item.technique})."
        elif item.technique in known_t:
            status, detail = (
                "ready",
                f"Jackal carries content for {item.technique}, but it was not exercised here.",
            )
        else:
            status, detail = (
                "gap",
                f"No Jackal content maps to {item.technique}: not rehearsed.",
            )
        rows.append(WeathervaneRow(item=item, status=status, detail=detail))

    rows.sort(
        key=lambda r: (
            STATUS_ORDER[r.status],
            -PREVALENCE_WEIGHT[r.item.prevalence],
            _TREND_RANK.get(r.item.trend, 1),
        )
    )
    total_w = sum(PREVALENCE_WEIGHT[r.item.prevalence] for r in rows)
    got_w = sum(PREVALENCE_WEIGHT[r.item.prevalence] for r in rows if r.status == "exercised")
    unexercised = [r for r in rows if r.status != "exercised"]
    top = min(
        unexercised,
        key=lambda r: (-PREVALENCE_WEIGHT[r.item.prevalence], _TREND_RANK.get(r.item.trend, 1)),
        default=None,
    )
    return Weathervane(
        engagement_id=engagement_id,
        updated=updated,
        rows=rows,
        coverage_weighted=round(got_w / total_w, 3) if total_w else 0.0,
        exercised=sum(r.status == "exercised" for r in rows),
        ready=sum(r.status == "ready" for r in rows),
        gaps=sum(r.status == "gap" for r in rows),
        top_gap=top.item.name if top else None,
    )
