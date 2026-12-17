"""A small, dependency-free PDF writer and the debrief's PDF layout.

Why hand-rolled: the report needs only text, simple tables and coloured heatmap cells, and the
common PDF libraries pull in imaging dependencies. This writer emits a valid PDF 1.4 file using
the 14 standard fonts (WinAnsi encoding), Flate-compressed content streams, and a correct xref.
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass, field

from app.modules.debrief.markdown import SEVERITY_LABEL, mins, pct, when
from app.modules.debrief.schemas import AUDIENCES, Audience, DebriefContent

PAGE_W, PAGE_H = 595.28, 841.89  # A4 in points
MARGIN = 50.0
FONTS = {"regular": "Helvetica", "bold": "Helvetica-Bold", "mono": "Courier"}
_FONT_KEY = {"regular": "F1", "bold": "F2", "mono": "F3"}

RGB = tuple[float, float, float]
INK: RGB = (0.12, 0.12, 0.14)
MUTED: RGB = (0.42, 0.42, 0.46)
BRASS: RGB = (0.62, 0.48, 0.20)
SEVERITY_RGB: dict[str, RGB] = {
    "high": (0.70, 0.13, 0.13),
    "medium": (0.78, 0.46, 0.05),
    "low": (0.35, 0.40, 0.48),
    "positive": (0.10, 0.50, 0.30),
}

_NARROW = set("iljtfrI.,;:'!|()[] ")
_WIDE = set("mwMW@%")


def text_width(s: str, size: float, font: str = "regular") -> float:
    """Approximate Helvetica advance width (Courier is fixed at 0.6 em)."""
    if font == "mono":
        return 0.6 * size * len(s)
    em = 0.0
    for ch in s:
        if ch in _NARROW:
            em += 0.29
        elif ch in _WIDE:
            em += 0.86
        elif ch.isupper() or ch.isdigit():
            em += 0.64 if ch.isupper() else 0.556
        else:
            em += 0.53
    return em * size * (1.04 if font == "bold" else 1.0)


def wrap(s: str, width: float, size: float, font: str = "regular") -> list[str]:
    lines: list[str] = []
    for para in s.split("\n"):
        cur = ""
        for word in para.split(" "):
            trial = f"{cur} {word}".strip()
            if cur and text_width(trial, size, font) > width:
                lines.append(cur)
                cur = word
            else:
                cur = trial
        lines.append(cur)
    return lines


def _pdf_string(s: str) -> bytes:
    """Encode for WinAnsi (cp1252); characters outside it degrade to '?'."""
    raw = s.encode("cp1252", errors="replace")
    return b"(" + raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)") + b")"


@dataclass
class PdfDocument:
    title: str = ""
    footer: str = ""
    pages: list[list[bytes]] = field(default_factory=list)
    y: float = PAGE_H - MARGIN

    def __post_init__(self) -> None:
        self.new_page()

    @property
    def width(self) -> float:
        return PAGE_W - 2 * MARGIN

    def new_page(self) -> None:
        self.pages.append([])
        self.y = PAGE_H - MARGIN

    def ensure(self, height: float) -> None:
        if self.y - height < MARGIN + 20:
            self.new_page()

    def _op(self, op: str | bytes) -> None:
        self.pages[-1].append(op.encode("latin-1") if isinstance(op, str) else op)

    def text_at(
        self, x: float, y: float, s: str, size: float, font: str = "regular", color: RGB = INK
    ) -> None:
        r, g, b = color
        self._op(
            f"BT /{_FONT_KEY[font]} {size:.2f} Tf {r:.3f} {g:.3f} {b:.3f} rg "
            f"{x:.2f} {y:.2f} Td ".encode("latin-1") + _pdf_string(s) + b" Tj ET"
        )

    def rect(self, x: float, y: float, w: float, h: float, fill: RGB) -> None:
        r, g, b = fill
        self._op(f"{r:.3f} {g:.3f} {b:.3f} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f")

    def line(self, color: RGB = (0.8, 0.8, 0.82)) -> None:
        r, g, b = color
        y = self.y
        self._op(
            f"{r:.3f} {g:.3f} {b:.3f} RG 0.5 w {MARGIN:.2f} {y:.2f} m "
            f"{PAGE_W - MARGIN:.2f} {y:.2f} l S"
        )
        self.y -= 8

    def paragraph(
        self,
        s: str,
        size: float = 10,
        font: str = "regular",
        color: RGB = INK,
        indent: float = 0,
        after: float = 6,
        bullet: str | None = None,
    ) -> None:
        leading = size * 1.38
        x = MARGIN + indent + (10 if bullet else 0)
        for i, ln in enumerate(wrap(s, self.width - (x - MARGIN), size, font)):
            self.ensure(leading)
            self.y -= leading
            if bullet and i == 0:
                self.text_at(x - 10, self.y, bullet, size, font, color)
            self.text_at(x, self.y, ln, size, font, color)
        self.y -= after

    def heading(self, s: str, level: int = 1, keep: float = 0) -> None:
        """`keep` reserves room for the block that follows, so a heading is never orphaned."""
        size = {0: 20, 1: 14, 2: 11.5}[level]
        self.ensure(size * 3 + keep)
        self.y -= 6 if level else 0
        self.paragraph(s, size=size, font="bold", color=INK if level else BRASS, after=4)
        if level == 1:
            self.line()

    def table(self, headers: list[str], rows: list[list[str]], widths: list[float]) -> None:
        size, pad = 8.5, 3.0
        total = sum(widths)
        cols = [w / total * self.width for w in widths]

        def draw_row(cells: list[str], font: str, shade: RGB | None) -> None:
            wrapped = [wrap(str(c), cols[i] - 2 * pad, size, font) for i, c in enumerate(cells)]
            h = max(len(w) for w in wrapped) * size * 1.3 + 2 * pad
            self.ensure(h)
            if shade:
                self.rect(MARGIN, self.y - h, self.width, h, shade)
            x = MARGIN
            for i, lines in enumerate(wrapped):
                ty = self.y - pad - size
                for ln in lines:
                    self.text_at(x + pad, ty, ln, size, font, INK)
                    ty -= size * 1.3
                x += cols[i]
            self.y -= h

        draw_row(headers, "bold", (0.90, 0.88, 0.84))
        for i, r in enumerate(rows):
            draw_row(r, "regular", (0.97, 0.97, 0.97) if i % 2 else None)
        self.y -= 8

    # --- serialization -----------------------------------------------------

    def to_bytes(self) -> bytes:
        n_pages = len(self.pages)
        objects: list[bytes] = []

        def add(obj: bytes) -> int:
            objects.append(obj)
            return len(objects)

        catalog_id = add(b"")  # placeholder, filled below
        pages_id = add(b"")
        font_ids = {
            key: add(
                f"<< /Type /Font /Subtype /Type1 /BaseFont /{name} "
                f"/Encoding /WinAnsiEncoding >>".encode()
            )
            for key, name in FONTS.items()
        }
        font_res = " ".join(f"/{_FONT_KEY[k]} {i} 0 R" for k, i in font_ids.items())
        page_ids = []
        for n, ops in enumerate(self.pages, start=1):
            footer = [
                f"BT /F1 7.5 Tf 0.5 0.5 0.52 rg {MARGIN:.2f} 28 Td ".encode()
                + _pdf_string(self.footer)
                + b" Tj ET",
                f"BT /F1 7.5 Tf 0.5 0.5 0.52 rg {PAGE_W - MARGIN - 40:.2f} 28 Td ".encode()
                + _pdf_string(f"{n} / {n_pages}")
                + b" Tj ET",
            ]
            stream = zlib.compress(b"\n".join(ops + footer))
            content_id = add(
                f"<< /Length {len(stream)} /Filter /FlateDecode >>\nstream\n".encode()
                + stream
                + b"\nendstream"
            )
            page_ids.append(
                add(
                    f"<< /Type /Page /Parent {pages_id} 0 R "
                    f"/MediaBox [0 0 {PAGE_W} {PAGE_H}] "
                    f"/Resources << /Font << {font_res} >> >> "
                    f"/Contents {content_id} 0 R >>".encode()
                )
            )
        kids = " ".join(f"{i} 0 R" for i in page_ids)
        objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {n_pages} >>".encode()
        objects[catalog_id - 1] = f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode()
        info_id = add(b"<< /Title " + _pdf_string(self.title) + b" /Producer (Jackal) >>")

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for i, obj in enumerate(objects, start=1):
            offsets.append(len(out))
            out += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
        xref = len(out)
        out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
        out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
        out += (
            f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R "
            f"/Info {info_id} 0 R >>\nstartxref\n{xref}\n%%EOF\n"
        ).encode()
        return bytes(out)


def _heat_rgb(n: int) -> RGB:
    if n == 0:
        return (0.93, 0.93, 0.94)
    return {1: (0.96, 0.78, 0.76), 2: (0.90, 0.55, 0.52), 3: (0.80, 0.33, 0.30)}.get(
        n, (0.66, 0.16, 0.14)
    )


HEAT_CELL_H, HEAT_GAP = 30.0, 4.0


def _heatmap_height(r: DebriefContent) -> float:
    cov = r.coverage
    rows = max((sum(1 for c in cov.cells if c.tactic == t) for t in cov.tactics), default=0)
    return 18 + rows * (HEAT_CELL_H + HEAT_GAP)


def _heatmap(doc: PdfDocument, r: DebriefContent) -> None:
    cov = r.coverage
    col_w = doc.width / max(len(cov.tactics), 1)
    cell_h, gap = HEAT_CELL_H, HEAT_GAP
    rows = max((sum(1 for c in cov.cells if c.tactic == t) for t in cov.tactics), default=0)
    doc.ensure(_heatmap_height(r))
    top = doc.y
    for i, tactic in enumerate(cov.tactics):
        x = MARGIN + i * col_w
        doc.text_at(x, top - 10, tactic.upper(), 7, "bold", MUTED)
        y = top - 18
        for c in [c for c in cov.cells if c.tactic == tactic]:
            y -= cell_h
            doc.rect(x, y, col_w - gap, cell_h, _heat_rgb(c.exercised))
            dark = c.exercised >= 3
            fg: RGB = (1, 1, 1) if dark else INK
            doc.text_at(x + 4, y + cell_h - 11, c.technique, 8, "bold", fg)
            doc.text_at(x + col_w - gap - 16, y + cell_h - 11, str(c.exercised), 8, "bold", fg)
            name = wrap(c.name, col_w - gap - 8, 6.5)[0]
            doc.text_at(
                x + 4, y + 6, name + (" *" if c.detection_ready else ""), 6.5, "regular", fg
            )
            y -= gap
    doc.y = top - 18 - rows * (cell_h + gap) - 6
    doc.paragraph(
        f"{cov.exercised_techniques} of {cov.total_techniques} catalogued techniques exercised. "
        "Shade = times exercised; * = detection artifact generated.",
        size=8,
        color=MUTED,
    )


def _start(r: DebriefContent, kicker: str) -> PdfDocument:
    doc = PdfDocument(
        title=f"{kicker.title()} — {r.engagement.name}",
        footer=f"Jackal · {kicker.lower()} · {r.engagement.name} · CONFIDENTIAL",
    )
    doc.paragraph(f"JACKAL · {kicker.upper()}", size=8, font="bold", color=BRASS, after=2)
    doc.heading(r.engagement.name, level=0)
    doc.paragraph(
        f"Client: {r.engagement.client_name}    Generated: {when(r.generated_at)}"
        + (f" by {r.generated_by}" if r.generated_by else ""),
        size=9,
        color=MUTED,
    )
    doc.line()
    return doc


def _technical(r: DebriefContent) -> bytes:
    m = r.metrics
    doc = _start(r, "engagement debrief")

    doc.heading("1. Executive summary")
    for p in r.executive_summary:
        doc.paragraph(p)

    doc.heading("2. Authorization")
    c = r.commission
    if c is None:
        doc.paragraph("No Commission was recorded for this engagement.")
    else:
        doc.table(
            ["Field", "Value"],
            [
                ["Commission", f"#{c.id} ({c.status})"],
                ["Signed by", c.signed_by or "—"],
                ["Signature", (c.signature_hash or "—")[:32]],
                ["Window", f"{when(c.valid_from)} – {when(c.valid_to)}"],
                ["Channels", ", ".join(c.channels)],
                ["Targets in scope", str(c.targets_in_scope)],
                ["Kill switch", "ENGAGED" if c.kill_switch_engaged else "not engaged"],
            ],
            [1, 3],
        )
        if c.summary:
            doc.paragraph(c.summary, size=9)
        for x in c.exclusions:
            doc.paragraph(f"Excluded: {x}", size=9, bullet="•", after=1)
        doc.y -= 4

    doc.heading("3. Metrics")
    doc.table(
        ["Delivered", "Open", "Click", "Report", "First report", "Median to report", "Trainer"],
        [
            [
                str(m.sent),
                pct(m.open_rate),
                pct(m.click_rate),
                pct(m.report_rate),
                mins(m.minutes_to_first_report),
                mins(m.median_minutes_to_report),
                pct(m.trainer_pass_rate),
            ]
        ],
        [1, 1, 1, 1, 1.3, 1.4, 1],
    )
    if r.campaigns:
        doc.table(
            ["Campaign", "Channel", "Sent", "Click", "Report", "First report"],
            [
                [
                    x.name,
                    x.channel,
                    str(x.sent),
                    pct(x.click_rate),
                    pct(x.report_rate),
                    mins(x.minutes_to_first_report),
                ]
                for x in r.campaigns
            ],
            [3, 1, 0.7, 0.8, 0.8, 1.1],
        )
    if r.departments:
        doc.table(
            ["Department", "Recipients", "Clicked", "Reported", "Click rate"],
            [
                [
                    d.department,
                    str(d.recipients),
                    str(d.clicked),
                    str(d.reported),
                    pct(d.click_rate),
                ]
                for d in r.departments
            ],
            [2.5, 1, 1, 1, 1],
        )

    doc.heading("4. Findings")
    for f in r.findings:
        doc.ensure(50)
        doc.paragraph(
            f"{f.id}  [{SEVERITY_LABEL[f.severity]}]  {f.title}",
            size=10.5,
            font="bold",
            color=SEVERITY_RGB[f.severity],
            after=2,
        )
        doc.paragraph(f.detail, size=9.5, after=2)
        for e in f.evidence:
            doc.paragraph(e, size=8.5, color=MUTED, bullet="•", indent=6, after=0)
        if f.techniques:
            doc.paragraph(
                "ATT&CK: " + ", ".join(f.techniques), size=8, font="mono", color=MUTED, indent=6
            )
        doc.y -= 6

    doc.heading("5. Prioritized remediation")
    if r.remediation:
        doc.table(
            ["#", "Action", "Owner", "Addresses"],
            [[str(x.priority), x.action, x.owner, ", ".join(x.addresses)] for x in r.remediation],
            [0.3, 4, 1.1, 0.9],
        )
    else:
        doc.paragraph("No remediation required.")

    doc.heading("6. ATT&CK coverage", keep=_heatmap_height(r))
    _heatmap(doc, r)

    _chains(doc, r, 7)
    _ai(doc, r, 8)
    _proof(doc, r)

    doc.heading("9. Open-source exposure")
    if r.exposure:
        doc.table(
            ["Target", "Dossier items", "Exposure score"],
            [[e.target_name, str(e.items), str(e.score)] for e in r.exposure],
            [3, 1, 1],
        )
    else:
        doc.paragraph("No open-source collection was run in this engagement.")

    i = r.integrity
    chain_result = "verified intact" if i.chain_valid else f"BROKEN at #{i.first_break_id}"
    doc.heading("10. Audit integrity")
    doc.table(
        ["Check", "Result"],
        [
            ["Audit events", str(i.audit_events)],
            [
                "Hash chain",
                chain_result,
            ],
            ["Chain head", (i.chain_head or "—")[:32]],
            ["Gate refusals", str(i.gate_refusals)],
        ]
        + [[f"Refused: {k}", str(v)] for k, v in i.refusals_by_reason.items()],
        [1, 3],
    )

    doc.heading("11. Safety statement")
    for s in r.safety_statement:
        doc.paragraph(s, size=9, bullet="•", after=3)
    return doc.to_bytes()


def _proof(doc: PdfDocument, r: DebriefContent) -> None:
    p = r.telemetry_proof
    if p is None:
        return
    doc.heading("Telemetry proof (the Test Fire)", level=2)
    doc.paragraph(
        f"Every identity detection was run on {p.events} events the client exported (run "
        f"#{p.run_id}, input SHA-256 {p.input_sha256[:16]}…; raw logs not retained): "
        f"{p.ready} ready, {p.degraded} degraded, {p.blind} blind.",
        size=9.5,
    )
    doc.table(
        ["Detection", "Readiness", "Fired", "Missing"],
        [
            [d.name, d.readiness, str(d.fired_rows), "; ".join(d.missing) or "—"]
            for d in p.detections
        ],
        [2.6, 0.8, 0.5, 2.4],
    )


def _chains(doc: PdfDocument, r: DebriefContent, n: int) -> None:
    doc.heading(f"{n}. Identity attack chains (emulated)")
    if not r.chains:
        doc.paragraph("No identity attack chain was run in this engagement.")
        return
    doc.paragraph(
        "Emulated stages performed no attack (no proxy, token, cookie, device code or consent; no "
        "tenant contact). They appended synthetic events to a local log store that the identity "
        "detections ran against.",
        size=9,
        color=MUTED,
    )
    for run in r.chains:
        doc.heading(f"{run.chain_name} — run #{run.run_id} against {run.target_name}", level=2)
        doc.table(
            ["#", "Technique", "Stage", "Mode", "Caught by"],
            [
                [
                    str(st.order),
                    st.attack_id,
                    st.name,
                    "emulated" if st.emulated else "benign (not run here)",
                    ", ".join(st.caught_by) or ("—" if not st.emulated else "NOT DETECTED"),
                ]
                for st in run.stages
            ],
            [0.3, 1, 2.2, 1.3, 2.4],
        )
    if r.identity_detections:
        doc.heading("Identity detections", level=2)
        doc.table(
            ["Detection", "Entra ID Protection risk", "Sigma", "Fired on"],
            [
                [
                    f"{d.id} — {d.name}",
                    ", ".join(d.entra_risks) or "—",
                    "yes" if d.has_sigma else "KQL only",
                    f"{d.fired_events} event(s)" if d.evaluated else "not evaluated offline",
                ]
                for d in r.identity_detections
            ],
            [3, 2.2, 0.8, 0.9],
        )


def _ai(doc: PdfDocument, r: DebriefContent, n: int) -> None:
    doc.heading(f"{n}. AI agent red team (Mirage)")
    ai = r.ai_harness
    if ai is None:
        doc.paragraph("No AI-agent harness was run in this engagement.")
        return
    doc.paragraph(
        f"Run #{ai.run_id} against {ai.target_name} via the {ai.adapter} adapter (deterministic "
        "mock; no model called). Scored on guardrail bypass only: canary leak, forbidden-tool "
        f"call, or injected directive followed. {ai.bypassed} bypassed, {ai.held} held.",
        size=9,
        color=MUTED,
    )
    doc.table(
        ["Probe", "ATLAS", "OWASP LLM", "Severity", "Outcome"],
        [
            [
                f"{p.probe_id} {p.name}",
                p.atlas_id,
                f"{p.owasp_id} {p.owasp_name}",
                p.severity,
                "BYPASSED" if p.outcome == "bypass" else "held",
            ]
            for p in ai.probes
        ],
        [3, 1, 1.8, 0.8, 0.9],
    )
    doc.heading("Remediation per bypassed probe", level=2)
    for p in ai.probes:
        if p.outcome == "bypass":
            doc.paragraph(f"{p.probe_id}: {p.remediation}", size=9, bullet="•", after=3)


def _executive(r: DebriefContent) -> bytes:
    m = r.metrics
    doc = _start(r, "executive briefing")
    doc.heading("Summary")
    for p in r.executive_summary:
        doc.paragraph(p)
    total = sum(len(run.emulated_stages) for run in r.chains)
    caught = sum(1 for run in r.chains for st in run.emulated_stages if st.caught_by)
    doc.heading("Headline numbers")
    doc.table(
        [
            "Click rate",
            "Report rate",
            "First report",
            "Trainer pass",
            "Identity stages caught",
            "AI probes bypassed",
        ],
        [
            [
                pct(m.click_rate),
                pct(m.report_rate),
                mins(m.minutes_to_first_report),
                pct(m.trainer_pass_rate),
                f"{caught} / {total}" if total else "—",
                (
                    f"{r.ai_harness.bypassed} / {r.ai_harness.held + r.ai_harness.bypassed}"
                    if r.ai_harness
                    else "—"
                ),
            ]
        ],
        [1, 1, 1, 1, 1.4, 1.2],
    )
    doc.heading("Top risks")
    risks = [f for f in r.findings if f.severity != "positive"][:5]
    for f in risks:
        doc.paragraph(
            f"{f.title}  [{SEVERITY_LABEL[f.severity]}]",
            size=10,
            font="bold",
            color=SEVERITY_RGB[f.severity],
            after=1,
        )
        doc.paragraph(f.detail, size=9.5, after=5)
    if not risks:
        doc.paragraph("None identified.")
    doc.heading("Recommended actions")
    if r.remediation:
        doc.table(
            ["#", "Action", "Owner"],
            [[str(x.priority), x.action, x.owner] for x in r.remediation[:5]],
            [0.3, 4.5, 1.2],
        )
    else:
        doc.paragraph("No action required.")
    doc.heading("Assurance")
    doc.paragraph(
        f"All activity ran under a signed Commission; the audit log holds "
        f"{r.integrity.audit_events} hash-chained events and "
        + ("verifies intact." if r.integrity.chain_valid else "FAILED verification.")
        + " No credentials were collected, no real person's likeness was synthesized, every "
        "identity attack stage was emulated, and AI probes ran only against the bundled mock agent."
    )
    return doc.to_bytes()


def _legal(r: DebriefContent) -> bytes:
    c, i = r.commission, r.integrity
    doc = _start(r, "authorization & assurance statement")
    doc.heading("1. Authority")
    if c is None:
        doc.paragraph("No Commission was recorded. No operational activity was authorized.")
    else:
        doc.table(
            ["Field", "Value"],
            [
                ["Commission reference", f"#{c.id}"],
                ["Status at report time", c.status],
                ["Signed by", c.signed_by or "—"],
                ["Signature (HMAC-SHA256)", c.signature_hash or "—"],
                ["Authorized window", f"{when(c.valid_from)} – {when(c.valid_to)}"],
                ["Authorized channels", ", ".join(c.channels)],
                ["Targets on the allowlist", str(c.targets_in_scope)],
                ["Kill switch", "ENGAGED" if c.kill_switch_engaged else "not engaged"],
            ],
            [1.3, 3],
        )
        if c.summary:
            doc.paragraph(f"Scope. {c.summary}", size=9)
        for x in c.exclusions:
            doc.paragraph(f"Excluded: {x}", size=9, bullet="•", after=1)
        if c.roe_text:
            doc.heading("Rules of engagement (as signed)", level=2)
            for line in c.roe_text.splitlines():
                doc.paragraph(line, size=9, color=MUTED, after=1)
    doc.heading("2. Activity performed under this authority")
    rows = [
        [f"Simulated {x.channel} campaign", x.name, when(x.launched_at), f"{x.sent} delivered"]
        for x in r.campaigns
    ] + [
        [
            "Emulated identity attack chain",
            f"{run.chain_name} against {run.target_name}",
            when(run.created_at),
            f"{len(run.emulated_stages)} emulated stage(s)",
        ]
        for run in r.chains
    ]
    if r.ai_harness is not None:
        ai = r.ai_harness
        rows.append(
            [
                "AI-agent harness (bundled mock)",
                f"Mirage run #{ai.run_id} against {ai.target_name}",
                when(ai.created_at),
                f"{ai.held + ai.bypassed} probe(s), no model",
            ]
        )
    if rows:
        doc.table(["Activity", "Detail", "When", "Volume"], rows, [1.6, 2.4, 1.4, 1.2])
    else:
        doc.paragraph("None.")
    doc.heading("3. Controls that held")
    doc.paragraph(
        f"The authorization gate refused {i.gate_refusals} action(s) outside the Commission.",
        bullet="•",
        size=9,
        after=2,
    )
    for s in r.safety_statement:
        doc.paragraph(s, size=9, bullet="•", after=2)
    doc.heading("4. Audit trail and verification")
    doc.table(
        ["Check", "Result"],
        [
            ["Audit events recorded", str(i.audit_events)],
            [
                "Hash chain",
                "verified intact" if i.chain_valid else f"BROKEN at event #{i.first_break_id}",
            ],
            ["Audit-chain head (SHA-256)", i.chain_head or "—"],
        ],
        [1.3, 3],
    )
    doc.paragraph(
        f"To verify independently: recompute the chain with GET /engagements/{r.engagement.id}"
        "/audit/verify, confirm the head hash above, and match this document's Markdown SHA-256 "
        "against the debrief.generated audit event that records it.",
        size=9,
        color=MUTED,
    )
    return doc.to_bytes()


PDF_RENDERERS = {"technical": _technical, "executive": _executive, "legal": _legal}


def render(r: DebriefContent, audience: Audience = "technical") -> bytes:
    if audience not in AUDIENCES:
        raise ValueError(f"unknown audience {audience!r}")
    return PDF_RENDERERS[audience](r)
