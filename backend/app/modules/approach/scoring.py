"""The "human attack surface" score: a simple, explainable weighted function over a dossier.

Each finding's data type falls into a category. A category's exposure is the sum of its findings'
confidence, saturating at `SATURATION`; the score is the weighted sum of category exposures,
scaled to 0–100. Deliberately simple so a client can follow the arithmetic in the debrief.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

CATEGORIES: dict[str, str] = {
    "email_address": "identity",
    "phone_number": "identity",
    "email_format": "identity",
    "job_title": "authority",
    "reporting_line": "authority",
    "approval_authority": "authority",
    "social_profile": "social",
    "public_post": "social",
    "travel_pattern": "pretext",
    "event_attendance": "pretext",
    "vendor_relationship": "pretext",
    "tech_stack": "technical",
    "mail_security": "technical",
    "lookalike_domain": "technical",
    "exposed_service": "technical",  # M9 Nmap enrichment (synthetic scan)
    "surface_note": "technical",
}

WEIGHTS: dict[str, float] = {
    "identity": 0.20,  # can they be reached?
    "authority": 0.25,  # is there something worth asking them for?
    "social": 0.15,  # how much do they reveal?
    "pretext": 0.25,  # is there a believable reason to contact them?
    "technical": 0.15,  # will the message land?
}

SATURATION = 1.5  # confidence-sum at which a category is considered fully exposed


@dataclass(frozen=True)
class CategoryScore:
    category: str
    weight: float
    exposure: float  # 0..1
    findings: int


@dataclass(frozen=True)
class SurfaceScore:
    score: int  # 0..100
    categories: list[CategoryScore]


def category_of(data_type: str) -> str:
    return CATEGORIES.get(data_type, "other")


def surface_score(items: Iterable[tuple[str, float]]) -> SurfaceScore:
    """`items` is (data_type, confidence) pairs."""
    sums: dict[str, float] = dict.fromkeys(WEIGHTS, 0.0)
    counts: dict[str, int] = dict.fromkeys(WEIGHTS, 0)
    for data_type, confidence in items:
        cat = category_of(data_type)
        if cat in sums:
            sums[cat] += max(0.0, min(1.0, confidence))
            counts[cat] += 1
    cats = [
        CategoryScore(cat, w, round(min(1.0, sums[cat] / SATURATION), 3), counts[cat])
        for cat, w in WEIGHTS.items()
    ]
    total = sum(c.weight * c.exposure for c in cats)
    return SurfaceScore(round(total * 100), cats)
