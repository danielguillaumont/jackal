"""Readiness drift: what changed in the client's telemetry between Test Fire runs.

A detection that was ready last month can go blind this month without anyone touching it: a log
pipeline change drops a field, a connector stops sending a table, an export changes shape. One
Test Fire run can't see that; a series can. This compares the latest run with the previous
*comparable* run (same input formats, so an Okta run is never judged against a Graph run) and
reports, per detection:

- **regressed**: ready -> degraded / blind, or degraded -> blind, with the fields that stopped
  arriving (`newly_missing`), which is usually the pipeline change to chase;
- **recovered**: the reverse;
- **dropped**: evaluated before, not evaluated now (its table vanished from the export);
- and, across the run, a **volume drop**: events per day down by more than half, the signature
  of a connector outage. On baseline (known clean) runs it also flags false positives per day
  more than doubling.

It reads only the kept run summaries: no logs, users or IPs.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel

Kind = Literal["regressed", "recovered", "dropped", "added", "noisier"]
Status = Literal["no_runs", "first_run", "no_comparable_run", "regressed", "stable", "improved"]

_RANK = {"ready": 2, "degraded": 1, "blind": 0}
VOLUME_DROP = 0.5  # events/day falling below half the previous run's
FP_GROWTH = 2.0  # baseline false positives/day more than doubling
HISTORY = 12  # runs shown in each detection's timeline


class DriftChange(BaseModel):
    detection_id: str
    name: str
    kind: Kind
    before: str | None
    after: str | None
    newly_missing: list[str] = []
    severity: Literal["high", "medium", "low", "info"]
    message: str


class VolumeChange(BaseModel):
    before_per_day: float
    after_per_day: float
    ratio: float
    dropped: bool


class TimelinePoint(BaseModel):
    run_id: int
    readiness: str | None  # None: not evaluated in that run


class DetectionTimeline(BaseModel):
    detection_id: str
    name: str
    points: list[TimelinePoint]


class DriftReport(BaseModel):
    engagement_id: int
    status: Status
    latest_run_id: int | None
    compared_to_run_id: int | None
    changes: list[DriftChange]
    volume: VolumeChange | None
    timeline: list[DetectionTimeline]
    summary: str


def _per_day(run: Any) -> float | None:
    if run.span_start is None or run.span_end is None:
        return None
    days = max((run.span_end - run.span_start).total_seconds() / 86_400, 1 / 24)
    return float(run.events) / days


def _by_id(run: Any) -> dict[str, dict[str, Any]]:
    return {r["id"]: r for r in run.results_json}


def _comparable(latest: Any, earlier: list[Any]) -> Any | None:
    formats = sorted(latest.formats_json)
    for run in reversed(earlier):
        if sorted(run.formats_json) == formats and run.baseline == latest.baseline:
            return run
    return None


def _compare(before: Any, after: Any) -> list[DriftChange]:
    old, new = _by_id(before), _by_id(after)
    changes: list[DriftChange] = []
    for det_id in sorted(set(old) | set(new)):
        a, b = old.get(det_id), new.get(det_id)
        name = (b or a or {}).get("name", det_id)
        if a and not b:
            changes.append(
                DriftChange(
                    detection_id=det_id,
                    name=name,
                    kind="dropped",
                    before=a["readiness"],
                    after=None,
                    severity="high" if a["readiness"] != "blind" else "low",
                    message=f"{name} was evaluated last run and isn't now: its log table is "
                    "missing from this export.",
                )
            )
            continue
        if b and not a:
            changes.append(
                DriftChange(
                    detection_id=det_id,
                    name=name,
                    kind="added",
                    before=None,
                    after=b["readiness"],
                    severity="info",
                    message=f"{name} is evaluated for the first time ({b['readiness']}).",
                )
            )
            continue
        assert a is not None and b is not None
        ra, rb = _RANK[a["readiness"]], _RANK[b["readiness"]]
        newly_missing = sorted(set(b.get("missing", [])) - set(a.get("missing", [])))
        if rb < ra:
            fields = (
                f" Fields that stopped arriving: {', '.join(newly_missing)}."
                if newly_missing
                else ""
            )
            changes.append(
                DriftChange(
                    detection_id=det_id,
                    name=name,
                    kind="regressed",
                    before=a["readiness"],
                    after=b["readiness"],
                    newly_missing=newly_missing,
                    severity="high" if b["readiness"] == "blind" else "medium",
                    message=f"{name} went from {a['readiness']} to {b['readiness']}.{fields}",
                )
            )
        elif rb > ra:
            changes.append(
                DriftChange(
                    detection_id=det_id,
                    name=name,
                    kind="recovered",
                    before=a["readiness"],
                    after=b["readiness"],
                    severity="info",
                    message=f"{name} recovered from {a['readiness']} to {b['readiness']}.",
                )
            )
        fa, fb = a.get("false_positives_per_day"), b.get("false_positives_per_day")
        if after.baseline and fa is not None and fb is not None and fb > max(fa, 0.1) * FP_GROWTH:
            changes.append(
                DriftChange(
                    detection_id=det_id,
                    name=name,
                    kind="noisier",
                    before=f"{fa:g}/day",
                    after=f"{fb:g}/day",
                    severity="medium",
                    message=f"{name} false positives on known-clean logs went from {fa:g} to "
                    f"{fb:g} a day; review its tuning.",
                )
            )
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    return sorted(changes, key=lambda c: (order[c.severity], c.detection_id))


def _timeline(runs: list[Any]) -> list[DetectionTimeline]:
    recent = runs[-HISTORY:]
    names: dict[str, str] = {}
    for run in recent:
        for r in run.results_json:
            names.setdefault(r["id"], r.get("name", r["id"]))
    return [
        DetectionTimeline(
            detection_id=det_id,
            name=names[det_id],
            points=[
                TimelinePoint(run_id=run.id, readiness=_by_id(run).get(det_id, {}).get("readiness"))
                for run in recent
            ],
        )
        for det_id in sorted(names)
    ]


def report(engagement_id: int, runs: list[Any]) -> DriftReport:
    """Drift for an engagement's runs, oldest first."""
    if not runs:
        return DriftReport(
            engagement_id=engagement_id,
            status="no_runs",
            latest_run_id=None,
            compared_to_run_id=None,
            changes=[],
            volume=None,
            timeline=[],
            summary="No Test Fire runs yet.",
        )
    latest = runs[-1]
    timeline = _timeline(runs)
    previous = _comparable(latest, runs[:-1])
    if previous is None:
        status: Status = "first_run" if len(runs) == 1 else "no_comparable_run"
        return DriftReport(
            engagement_id=engagement_id,
            status=status,
            latest_run_id=latest.id,
            compared_to_run_id=None,
            changes=[],
            volume=None,
            timeline=timeline,
            summary=(
                "One run so far; drift needs a second run of the same export type."
                if status == "first_run"
                else "No earlier run of the same export type to compare with."
            ),
        )

    changes = _compare(previous, latest)
    volume = None
    before, after = _per_day(previous), _per_day(latest)
    if before and after is not None:
        ratio = after / before
        volume = VolumeChange(
            before_per_day=round(before, 1),
            after_per_day=round(after, 1),
            ratio=round(ratio, 3),
            dropped=ratio < VOLUME_DROP,
        )
    regressed = [c for c in changes if c.kind in ("regressed", "dropped", "noisier")]
    serious = [c for c in regressed if c.severity in ("high", "medium")]
    if serious or (volume and volume.dropped):
        status = "regressed"
    elif any(c.kind == "recovered" for c in changes):
        status = "improved"
    else:
        status = "stable"
    parts = []
    if serious:
        parts.append(f"{len(serious)} detection(s) lost readiness or got noisier")
    if volume and volume.dropped:
        parts.append(
            f"log volume fell to {volume.ratio:.0%} of the previous run "
            f"({volume.after_per_day:g} vs {volume.before_per_day:g} events a day)"
        )
    if not parts:
        parts.append("no detection lost readiness" if status == "stable" else "readiness improved")
    return DriftReport(
        engagement_id=engagement_id,
        status=status,
        latest_run_id=latest.id,
        compared_to_run_id=previous.id,
        changes=changes,
        volume=volume,
        timeline=timeline,
        summary=f"Since run #{previous.id}: " + "; ".join(parts) + ".",
    )
