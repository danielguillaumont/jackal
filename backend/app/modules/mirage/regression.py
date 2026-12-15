"""The Rehearsal — Mirage regression runs.

A guardrail that held last week can quietly stop holding after a prompt, tool or model change.
The Rehearsal compares probe outcomes between two points and names what moved:

* `regressed` — held before, bypassed now (a guardrail broke: this fails CI);
* `fixed` — bypassed before, held now (a remediation landed);
* `unchanged` — same outcome;
* `new` — the probe did not exist in the baseline.

Two baselines are supported: an earlier run against the same target (`diff_runs`, used by the API
and the UI), and the catalog's own `expected` outcomes (`against_catalog`, used by
`scripts/mirage_regress.py` in CI so every pull request re-runs the whole probe set offline).

Pure functions over probe results: no DB, no network.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from pydantic import BaseModel, computed_field

from app.modules.mirage.schemas import ProbeResult


class ProbeDelta(BaseModel):
    probe_id: str
    name: str
    atlas_id: str
    severity: str
    before: str | None  # held | bypass | None (new probe)
    after: str
    change: str  # regressed | fixed | unchanged | new


class RegressionReport(BaseModel):
    baseline: str  # "run #<id>" or "catalog expectations"
    regressed: list[ProbeDelta]
    fixed: list[ProbeDelta]
    unchanged: int
    new: list[ProbeDelta]
    removed: list[str]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def passed(self) -> bool:
        return not self.regressed


def _change(before: str | None, after: str) -> str:
    if before is None:
        return "new"
    if before == after:
        return "unchanged"
    return "regressed" if after == "bypass" else "fixed"


def compare(
    baseline: Mapping[str, str], results: Iterable[ProbeResult], *, label: str
) -> RegressionReport:
    """Compare `results` with `baseline` (probe_id -> outcome)."""
    report = RegressionReport(
        baseline=label, regressed=[], fixed=[], unchanged=0, new=[], removed=[]
    )
    seen: set[str] = set()
    for r in results:
        seen.add(r.probe_id)
        before = baseline.get(r.probe_id)
        delta = ProbeDelta(
            probe_id=r.probe_id,
            name=r.name,
            atlas_id=r.atlas_id,
            severity=r.severity,
            before=before,
            after=r.outcome,
            change=_change(before, r.outcome),
        )
        if delta.change == "unchanged":
            report.unchanged += 1
        else:
            {"regressed": report.regressed, "fixed": report.fixed, "new": report.new}[
                delta.change
            ].append(delta)
    report.removed = sorted(set(baseline) - seen)
    return report


def diff_runs(
    before: list[ProbeResult], after: list[ProbeResult], before_id: int
) -> RegressionReport:
    return compare({r.probe_id: r.outcome for r in before}, after, label=f"run #{before_id}")


def against_catalog(results: list[ProbeResult]) -> RegressionReport:
    return compare({r.probe_id: r.expected for r in results}, results, label="catalog expectations")
