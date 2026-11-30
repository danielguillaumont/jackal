"""Render a debrief as Markdown — the canonical, hashable form of the report."""

from __future__ import annotations

from datetime import datetime

from app.core.clock import to_utc
from app.modules.debrief.schemas import DebriefContent

SEVERITY_LABEL = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "positive": "POSITIVE"}


def pct(x: float | None) -> str:
    return "—" if x is None else f"{round(x * 100)}%"


def mins(x: float | None) -> str:
    return "—" if x is None else f"{x:g} min"


def when(d: datetime | None) -> str:
    return "—" if d is None else to_utc(d).strftime("%Y-%m-%d %H:%M UTC")


def _cell(s: object) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def table(headers: list[str], rows: list[list[object]]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(_cell(c) for c in r) + " |" for r in rows]
    return out


def heat_symbol(exercised: int, ready: bool) -> str:
    level = "·" if exercised == 0 else "▮" * min(exercised, 4)
    return f"{level}{' ✓' if ready else ''}"


def render(r: DebriefContent) -> str:
    m = r.metrics
    L: list[str] = [
        f"# Debrief — {r.engagement.name}",
        "",
        f"**Client:** {r.engagement.client_name}  ",
        f"**Generated:** {when(r.generated_at)}"
        + (f" by {r.generated_by}" if r.generated_by else "")
        + "  ",
        f"**Engagement status:** {r.engagement.status}",
        "",
        "> CONFIDENTIAL — prepared for the commissioning client. Recipients are reported in "
        "aggregate only.",
        "",
        "## 1. Executive summary",
        "",
    ]
    for p in r.executive_summary:
        L += [p, ""]

    L += ["## 2. Authorization", ""]
    c = r.commission
    if c is None:
        L += ["No Commission was recorded for this engagement.", ""]
    else:
        L += table(
            ["Field", "Value"],
            [
                ["Commission", f"#{c.id} ({c.status})"],
                ["Signed by", c.signed_by or "—"],
                ["Signature", f"`{c.signature_hash[:16]}…`" if c.signature_hash else "—"],
                ["Window", f"{when(c.valid_from)} → {when(c.valid_to)}"],
                ["Channels", ", ".join(c.channels)],
                ["Targets in scope", c.targets_in_scope],
                ["Kill switch", "ENGAGED" if c.kill_switch_engaged else "not engaged"],
            ],
        )
        L.append("")
        if c.summary:
            L += [f"**Scope.** {c.summary}", ""]
        if c.objectives:
            L += ["**Objectives**", ""] + [f"- {o}" for o in c.objectives] + [""]
        if c.exclusions:
            L += ["**Exclusions**", ""] + [f"- {x}" for x in c.exclusions] + [""]

    L += ["## 3. Metrics", ""]
    L += table(
        ["Metric", "Value"],
        [
            ["Campaigns launched", m.campaigns_launched],
            ["Messages delivered", m.sent],
            ["Open rate", pct(m.open_rate)],
            ["Click rate", pct(m.click_rate)],
            ["Report rate", pct(m.report_rate)],
            ["Time to first report", mins(m.minutes_to_first_report)],
            ["Median time to report", mins(m.median_minutes_to_report)],
            ["Median time to click", mins(m.median_minutes_to_click)],
            ["Completed awareness page", m.trained],
            ["Vishing trainer pass rate", pct(m.trainer_pass_rate)],
        ],
    )
    L.append("")
    if r.campaigns:
        L += ["### By campaign", ""]
        L += table(
            ["Campaign", "Channel", "Launched", "Sent", "Click", "Report", "First report"],
            [
                [
                    x.name,
                    x.channel,
                    when(x.launched_at),
                    x.sent,
                    pct(x.click_rate),
                    pct(x.report_rate),
                    mins(x.minutes_to_first_report),
                ]
                for x in r.campaigns
            ],
        )
        L.append("")
    if r.departments:
        L += ["### By department", ""]
        L += table(
            ["Department", "Recipients", "Clicked", "Reported", "Click rate", "Report rate"],
            [
                [
                    d.department,
                    d.recipients,
                    d.clicked,
                    d.reported,
                    pct(d.click_rate),
                    pct(d.report_rate),
                ]
                for d in r.departments
            ],
        )
        L.append("")

    L += ["## 4. Findings", ""]
    if not r.findings:
        L += ["No findings.", ""]
    for f in r.findings:
        L += [f"### {f.id} · {f.title} — {SEVERITY_LABEL[f.severity]}", "", f.detail, ""]
        L += [f"- {e}" for e in f.evidence]
        if f.techniques:
            L.append(f"- ATT&CK: {', '.join(f.techniques)}")
        L.append("")

    L += ["## 5. Prioritized remediation", ""]
    if not r.remediation:
        L += ["No remediation required.", ""]
    else:
        L += table(
            ["#", "Action", "Owner", "Addresses"],
            [[x.priority, x.action, x.owner, ", ".join(x.addresses)] for x in r.remediation],
        )
        L.append("")
        for x in r.remediation:
            L += [f"{x.priority}. **{x.action}** — {x.rationale}"]
        L.append("")

    cov = r.coverage
    L += [
        "## 6. ATT&CK coverage",
        "",
        f"{cov.exercised_techniques} of {cov.total_techniques} catalogued techniques exercised. "
        "▮ = times exercised (capped at 4), ✓ = detection artifact generated.",
        "",
    ]
    L += table(
        ["Tactic", "Technique", "Name", "Exercised", "Detectability"],
        [
            [
                x.tactic,
                x.technique,
                x.name,
                heat_symbol(x.exercised, x.detection_ready),
                x.detectability,
            ]
            for x in cov.cells
        ],
    )
    L.append("")

    L += ["## 7. Open-source exposure", ""]
    if r.exposure:
        L += table(
            ["Target", "Dossier items", "Exposure score"],
            [[e.target_name, e.items, e.score] for e in r.exposure],
        )
    else:
        L.append("No open-source collection was run in this engagement.")
    L.append("")

    i = r.integrity
    chain_result = "verified intact" if i.chain_valid else f"BROKEN at #{i.first_break_id}"
    integrity_rows: list[list[object]] = [
        ["Audit events", i.audit_events],
        ["Hash chain", chain_result],
        ["Chain head", f"`{i.chain_head[:16]}…`" if i.chain_head else "—"],
        ["Gate refusals", i.gate_refusals],
    ]
    integrity_rows += [[f"Refused: {k}", v] for k, v in i.refusals_by_reason.items()]
    L += ["## 8. Audit integrity", ""]
    L += table(["Check", "Result"], integrity_rows)
    L += ["", "## 9. Safety statement", ""]
    L += [f"- {s}" for s in r.safety_statement]
    L.append("")
    return "\n".join(L)
