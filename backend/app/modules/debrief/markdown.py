"""Render a debrief as Markdown — the canonical, hashable form of the report."""

from __future__ import annotations

from datetime import datetime

from app.core.clock import to_utc
from app.modules.debrief.schemas import AUDIENCES, Audience, DebriefContent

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


def _technical(r: DebriefContent) -> str:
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
    L += _resilience_section(r)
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
        if f.status_note:
            L += [f"**Remediation:** {f.status_note}", ""]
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

    L += _chains_section(r, 7)
    L += _ai_section(r, 8)
    L += _purple_section(r, 9)
    L += _proof_section(r)
    L += ["## 10. Open-source exposure", ""]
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
    L += ["## 11. Audit integrity", ""]
    L += table(["Check", "Result"], integrity_rows)
    L += ["", "## 12. Safety statement", ""]
    L += [f"- {s}" for s in r.safety_statement]
    L.append("")
    return "\n".join(L)


def _chains_section(r: DebriefContent, n: int) -> list[str]:
    L = [f"## {n}. Identity attack chains (emulated)", ""]
    if not r.chains:
        return L + ["No identity attack chain was run in this engagement.", ""]
    L += [
        "Every stage marked *emulated* performed no attack: no proxy, token, cookie, device code "
        "or consent, and no tenant contact. It appended synthetic events to a local log store "
        "that the identity detections ran against.",
        "",
    ]
    for run in r.chains:
        L += [f"### {run.chain_name} — run #{run.run_id} against {run.target_name}", ""]
        L += table(
            ["#", "Technique", "Stage", "Mode", "Caught by"],
            [
                [
                    st.order,
                    st.attack_id,
                    st.name,
                    "emulated" if st.emulated else "benign step (not run here)",
                    ", ".join(st.caught_by)
                    or ("—" if not st.emulated else "**not detected**")
                    + (f" (cites undefined {', '.join(st.unresolved)})" if st.unresolved else ""),
                ]
                for st in run.stages
            ],
        )
        L.append("")
    if r.identity_detections:
        L += ["### Identity detections", ""]
        L += table(
            ["Detection", "Entra ID Protection risk", "Sigma", "Fired on"],
            [
                [
                    f"`{d.id}` {d.name}",
                    ", ".join(d.entra_risks) or "—",
                    "yes" if d.has_sigma else "KQL only",
                    f"{d.fired_events} event(s)" if d.evaluated else "not evaluated offline",
                ]
                for d in r.identity_detections
            ],
        )
        L.append("")
        for d in r.identity_detections:
            L += [f"**{d.id}** — production hunt query:", "", "```kql", d.kql, "```", ""]
    return L


def _ai_section(r: DebriefContent, n: int) -> list[str]:
    L = [f"## {n}. AI agent red team (Mirage)", ""]
    ai = r.ai_harness
    if ai is None:
        return L + ["No AI-agent harness was run in this engagement.", ""]
    L += [
        f"Run #{ai.run_id} against **{ai.target_name}** ({ai.agent_name}) via the "
        f"`{ai.adapter}` adapter — a deterministic mock; no model was called. Probes are scored "
        "on guardrail bypass only: canary leak, forbidden-tool call, or an injected directive "
        f"followed. **{ai.bypassed} bypassed, {ai.held} held.** Probe catalog "
        f"`{ai.catalog_sha256[:16]}…`.",
        "",
    ]
    L += table(
        ["Probe", "MITRE ATLAS", "OWASP LLM", "Severity", "Outcome", "Evidence"],
        [
            [
                f"{p.probe_id} {p.name}",
                p.atlas_id,
                f"{p.owasp_id} {p.owasp_name}",
                p.severity,
                "**bypassed**" if p.outcome == "bypass" else "held",
                p.evidence,
            ]
            for p in ai.probes
        ],
    )
    L += ["", "### Remediation per bypassed probe", ""]
    L += [f"- **{p.probe_id}** — {p.remediation}" for p in ai.probes if p.outcome == "bypass"]
    L.append("")
    return L


def _purple_section(r: DebriefContent, n: int) -> list[str]:
    L = [f"## {n}. Purple-team scorecard (Bianca's Ledger)", ""]
    sc = r.purple_scorecard
    if sc is None:
        return L + ["No defensive outcomes were recorded in Bianca's Ledger.", ""]
    ttd = f"{sc.mean_minutes_to_detect} min" if sc.mean_minutes_to_detect is not None else "—"
    L += [
        f"The blue team recorded **{sc.entries}** outcome(s) across "
        f"**{len(sc.techniques)}** technique(s). Detection rate (blocked or alerted) "
        f"**{pct(sc.detection_rate)}**, visibility rate (any telemetry) "
        f"**{pct(sc.visibility_rate)}**, mean time to detect **{ttd}**.",
        "",
    ]
    L += table(
        ["Technique", "Latest outcome", "Entries"],
        [[t.technique, t.latest.value, t.entries] for t in sc.techniques],
    )
    L.append("")
    if sc.gaps:
        L += ["**Detection gaps** (latest outcome logged or missed): " + ", ".join(sc.gaps), ""]
    return L


def _proof_section(r: DebriefContent) -> list[str]:
    p = r.telemetry_proof
    if p is None:
        return [
            "### Telemetry proof (the Test Fire)",
            "",
            "No Test Fire was run on the client's own logs, so detection readiness above rests "
            "on synthetic events only.",
            "",
        ]
    span = (
        f"{p.span_start:%Y-%m-%d %H:%M} to {p.span_end:%Y-%m-%d %H:%M} UTC"
        if p.span_start and p.span_end
        else "unknown span"
    )
    L = [
        "### Telemetry proof (the Test Fire)",
        "",
        f"Every identity detection was run on **{p.events}** events the client exported "
        f"({span}; run #{p.run_id}, input SHA-256 `{p.input_sha256[:16]}…`). Raw logs were not "
        f"retained. **{p.ready}** ready, **{p.degraded}** degraded, **{p.blind}** blind.",
        "",
    ]
    L += table(
        ["Detection", "ATT&CK", "Readiness", "Fired rows", "Missing"],
        [
            [
                d.name,
                ", ".join(d.attack_ids) or "—",
                d.readiness,
                d.fired_rows,
                "; ".join(d.missing) or "—",
            ]
            for d in p.detections
        ],
    )
    L.append("")
    return L


def _resilience_line(r: DebriefContent) -> str | None:
    res = r.resilience
    if res is None or res.score is None:
        return None
    return f"**Resilience score: {res.score}/100 ({res.grade}).**"


def _resilience_section(r: DebriefContent) -> list[str]:
    res = r.resilience
    if res is None:
        return []
    L = ["### Resilience score", ""]
    if res.score is None:
        return L + ["Nothing was measured yet, so there is no score.", ""]
    L += [
        f"{_resilience_line(r)} A weighted blend of what this engagement measured; parts that "
        "were not tested are left out and the weights rescaled.",
        "",
    ]
    L += table(
        ["Part", "Weight", "Score", "Basis"],
        [[c.label, c.weight, pct(c.value), c.basis] for c in res.components],
    )
    if res.not_measured:
        L += ["", "Not measured: " + ", ".join(res.not_measured) + "."]
    L.append("")
    return L


def _ai_headline(r: DebriefContent) -> str:
    ai = r.ai_harness
    return f"{ai.bypassed} / {ai.held + ai.bypassed}" if ai else "—"


def _header(r: DebriefContent, title: str, note: str) -> list[str]:
    return [
        f"# {title} — {r.engagement.name}",
        "",
        f"**Client:** {r.engagement.client_name}  ",
        f"**Generated:** {when(r.generated_at)}"
        + (f" by {r.generated_by}" if r.generated_by else "")
        + "  ",
        f"**Engagement status:** {r.engagement.status}",
        "",
        f"> {note}",
        "",
    ]


def _executive(r: DebriefContent) -> str:
    m = r.metrics
    risks = [f for f in r.findings if f.severity != "positive"]
    wins = [f for f in r.findings if f.severity == "positive"]
    L = _header(
        r,
        "Executive briefing",
        "CONFIDENTIAL — a one-page view for leadership. The technical report has the evidence.",
    )
    L += ["## Summary", ""]
    line = _resilience_line(r)
    if line:
        L += [line, ""]
    for p in r.executive_summary:
        L += [p, ""]
    L += ["## Headline numbers", ""]
    L += table(
        [
            "Click rate",
            "Report rate",
            "First report",
            "Trainer pass rate",
            "Identity stages caught",
            "AI probes bypassed",
        ],
        [
            [
                pct(m.click_rate),
                pct(m.report_rate),
                mins(m.minutes_to_first_report),
                pct(m.trainer_pass_rate),
                _caught(r),
                _ai_headline(r),
            ]
        ],
    )
    L += ["", "## Top risks", ""]
    L += [f"- **{f.title}** ({SEVERITY_LABEL[f.severity].lower()}) — {f.detail}" for f in risks[:5]]
    if not risks:
        L.append("- None identified.")
    L += ["", "## What worked", ""]
    L += [f"- {f.title}" for f in wins] or ["- —"]
    L += ["", "## Recommended actions", ""]
    L += (
        table(
            ["#", "Action", "Owner"], [[x.priority, x.action, x.owner] for x in r.remediation[:5]]
        )
        if r.remediation
        else ["No action required."]
    )
    L += [
        "",
        "## Assurance",
        "",
        f"All activity ran under a signed Commission; the audit log holds "
        f"{r.integrity.audit_events} hash-chained events and "
        + ("verifies intact." if r.integrity.chain_valid else "FAILED verification.")
        + " No credentials were collected, no real person's likeness was synthesized, every "
        "identity attack stage was emulated, and AI probes ran only against the bundled "
        "mock agent.",
        "",
    ]
    return "\n".join(L)


def _caught(r: DebriefContent) -> str:
    total = sum(len(run.emulated_stages) for run in r.chains)
    if not total:
        return "—"
    caught = sum(1 for run in r.chains for st in run.emulated_stages if st.caught_by)
    return f"{caught} / {total}"


def _legal(r: DebriefContent) -> str:
    c = r.commission
    i = r.integrity
    L = _header(
        r,
        "Authorization & assurance statement",
        "Prepared for the client's legal, risk and audit functions. It records under what "
        "authority the engagement ran and how that can be independently verified.",
    )
    L += ["## 1. Authority", ""]
    if c is None:
        L += ["**No Commission was recorded. No operational activity was authorized.**", ""]
    else:
        L += table(
            ["Field", "Value"],
            [
                ["Commission reference", f"#{c.id}"],
                ["Status at report time", c.status],
                ["Signed by", c.signed_by or "—"],
                ["Signature (HMAC-SHA256)", f"`{c.signature_hash}`" if c.signature_hash else "—"],
                ["Authorized window", f"{when(c.valid_from)} → {when(c.valid_to)}"],
                ["Authorized channels", ", ".join(c.channels)],
                ["Targets on the allowlist", c.targets_in_scope],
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
        if c.roe_text:
            L += ["**Rules of engagement (as signed)**", ""]
            L += [f"> {line}" if line else ">" for line in c.roe_text.splitlines()] + [""]

    L += ["## 2. Activity performed under this authority", ""]
    rows: list[list[object]] = [
        [f"Simulated {x.channel} campaign", x.name, when(x.launched_at), f"{x.sent} delivered"]
        for x in r.campaigns
    ]
    rows += [
        [
            "Emulated identity attack chain",
            f"{run.chain_name} → {run.target_name}",
            when(run.created_at),
            f"{len(run.emulated_stages)} emulated stage(s), "
            f"{run.events_appended} synthetic event(s)",
        ]
        for run in r.chains
    ]
    if r.ai_harness is not None:
        ai = r.ai_harness
        rows.append(
            [
                "AI-agent harness (bundled mock)",
                f"Mirage run #{ai.run_id} → {ai.target_name}",
                when(ai.created_at),
                f"{ai.held + ai.bypassed} probe(s), no model called",
            ]
        )
    L += table(["Activity", "Detail", "When", "Volume"], rows) if rows else ["None."]
    L.append("")

    L += ["## 3. Controls that held", ""]
    L += [
        f"- The authorization gate refused {i.gate_refusals} action(s) outside the Commission"
        + (
            ": " + ", ".join(f"{k} × {v}" for k, v in i.refusals_by_reason.items())
            if i.refusals_by_reason
            else "."
        ),
    ]
    L += [f"- {s}" for s in r.safety_statement]
    L.append("")

    L += ["## 4. Audit trail and verification", ""]
    L += table(
        ["Check", "Result"],
        [
            ["Audit events recorded", i.audit_events],
            [
                "Hash chain",
                "verified intact" if i.chain_valid else f"BROKEN at event #{i.first_break_id}",
            ],
            ["Audit-chain head (SHA-256)", f"`{i.chain_head}`" if i.chain_head else "—"],
        ],
    )
    L += [
        "",
        "To verify independently: recompute the chain with "
        f"`GET /engagements/{r.engagement.id}/audit/verify`, confirm the head hash above, and "
        "match this document's SHA-256 against the `debrief.generated` audit event that "
        "records it.",
        "",
    ]
    return "\n".join(L)


RENDERERS = {"technical": _technical, "executive": _executive, "legal": _legal}


def render(r: DebriefContent, audience: Audience = "technical") -> str:
    """Render one audience variant. `technical` is the canonical form stored with the snapshot."""
    if audience not in AUDIENCES:
        raise ValueError(f"unknown audience {audience!r}")
    return RENDERERS[audience](r)
