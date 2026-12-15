"""The resilience score: one number a board can track between engagements.

It blends what the engagement actually measured, each part scaled 0-1:

* people — did staff resist the simulated lures and report them (1 - click rate, report rate);
* awareness — the vishing detection trainer's pass rate;
* detection — the blue team's Ledger detection rate, or, without a Ledger, the share of emulated
  identity stages the detections caught;
* SOC triage — the mean Drill score;
* AI guardrails — the share of Mirage probes the agent held.

A part with no data is left out and the remaining weights are rescaled, so the score never rewards
or punishes what was not tested. The parts and their bases are always reported with the number.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel

WEIGHTS: dict[str, int] = {"people": 30, "awareness": 10, "detection": 25, "soc": 15, "ai": 20}
LABELS: dict[str, str] = {
    "people": "People (simulated lures)",
    "awareness": "Awareness (vishing trainer)",
    "detection": "Detection",
    "soc": "SOC triage (Drill)",
    "ai": "AI guardrails (Mirage)",
}
Grade = Literal["strong", "fair", "weak"]


class Component(BaseModel):
    key: str
    label: str
    value: float  # 0-1
    weight: int
    basis: str


class Resilience(BaseModel):
    score: int | None  # 0-100; None when nothing was measured
    grade: Grade | None
    components: list[Component]
    not_measured: list[str]


def grade(score: int) -> Grade:
    return "strong" if score >= 80 else "fair" if score >= 60 else "weak"


def compute(
    *,
    sent: int,
    click_rate: float,
    report_rate: float,
    trainer_pass_rate: float | None,
    ledger_detection_rate: float | None,
    identity_stages: tuple[int, int] | None,  # (caught, emulated)
    drill_scores: list[int],
    ai_held_bypassed: tuple[int, int] | None,
) -> Resilience:
    parts: dict[str, tuple[float, str]] = {}
    if sent:
        value = 0.5 * (1 - click_rate) + 0.5 * report_rate
        parts["people"] = (
            value,
            f"{round(click_rate * 100)}% clicked, {round(report_rate * 100)}% reported "
            f"of {sent} delivered",
        )
    if trainer_pass_rate is not None:
        parts["awareness"] = (trainer_pass_rate, f"{round(trainer_pass_rate * 100)}% passed")
    if ledger_detection_rate is not None:
        parts["detection"] = (
            ledger_detection_rate,
            f"Ledger: {round(ledger_detection_rate * 100)}% blocked or alerted",
        )
    elif identity_stages and identity_stages[1]:
        caught, total = identity_stages
        parts["detection"] = (
            caught / total,
            f"{caught} of {total} emulated identity stages caught",
        )
    if drill_scores:
        mean = sum(drill_scores) / len(drill_scores)
        parts["soc"] = (mean / 100, f"mean Drill score {round(mean)} over {len(drill_scores)}")
    if ai_held_bypassed and sum(ai_held_bypassed):
        held, bypassed = ai_held_bypassed
        parts["ai"] = (held / (held + bypassed), f"{held} of {held + bypassed} probes held")

    components = [
        Component(key=k, label=LABELS[k], value=round(v, 3), weight=WEIGHTS[k], basis=b)
        for k, (v, b) in parts.items()
    ]
    missing = [LABELS[k] for k in WEIGHTS if k not in parts]
    if not components:
        return Resilience(score=None, grade=None, components=[], not_measured=missing)
    total_weight = sum(c.weight for c in components)
    score = round(100 * sum(c.value * c.weight for c in components) / total_weight)
    return Resilience(score=score, grade=grade(score), components=components, not_measured=missing)
