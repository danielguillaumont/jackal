// Step 7 — The Debrief: one click compiles the engagement into a client report; preview it here,
// then download Markdown or PDF. Each report is an immutable snapshot whose SHA-256 is in the audit log.

import { useCallback, useEffect, useState } from "react";
import {
  api,
  type AssistDraft,
  type Audience,
  type DebriefContent,
  type DebriefRead,
  type DebriefSummary,
  type Severity,
} from "../api/client";
import AuditLog from "../components/AuditLog";
import WinthropRoom from "../components/WinthropRoom";
import { Badge, Button, Card, Empty, ErrorNote, fmtTime, short } from "../components/ui";
import { useSession } from "../session";
import RemediationTracker from "../components/RemediationTracker";

const SEVERITY_TONE: Record<Severity, "bad" | "warn" | "neutral" | "good"> = {
  high: "bad",
  medium: "warn",
  low: "neutral",
  positive: "good",
};

const pct = (x: number | null | undefined) => (x === null || x === undefined ? "—" : `${Math.round(x * 100)}%`);
const mins = (x: number | null | undefined) => (x === null || x === undefined ? "—" : `${x} min`);

function Stat({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <div className="rounded-lg border border-ink-700 bg-ink-950 px-4 py-3">
      <div className="text-[11px] uppercase tracking-wider text-paper-500">{label}</div>
      <div className={`mt-1 font-display text-2xl ${tone ?? "text-paper-100"}`}>{value}</div>
    </div>
  );
}

function heat(n: number): string {
  if (n === 0) return "bg-ink-800 text-paper-500";
  if (n === 1) return "bg-red-team/25 text-red-200";
  if (n <= 3) return "bg-red-team/45 text-red-100";
  return "bg-red-team/70 text-white";
}

const GRADE_TONE = { strong: "text-emerald-300", fair: "text-amber-300", weak: "text-red-300" } as const;

function ResilienceCard({ res }: { res: NonNullable<DebriefContent["resilience"]> }) {
  if (res.score === null) return null;
  return (
    <section className="rounded-lg border border-ink-700 p-4">
      <div className="flex flex-wrap items-baseline gap-3">
        <h3 className="font-display text-lg text-paper-100">Resilience score</h3>
        <span className={`font-display text-4xl ${res.grade ? GRADE_TONE[res.grade] : ""}`}>{res.score}</span>
        <span className="text-sm text-paper-500">/ 100 · {res.grade}</span>
      </div>
      <div className="mt-3 grid gap-2 md:grid-cols-2 xl:grid-cols-5">
        {res.components.map((c) => (
          <div key={c.key} className="rounded border border-ink-700 p-2 text-xs">
            <div className="flex justify-between text-paper-100">
              <span>{c.label}</span>
              <span className="font-mono">{Math.round(c.value * 100)}%</span>
            </div>
            <div className="mt-1 h-1.5 rounded bg-ink-800">
              <div className="h-1.5 rounded bg-brass-400" style={{ width: `${Math.round(c.value * 100)}%` }} />
            </div>
            <div className="mt-1 text-paper-500">
              weight {c.weight} · {c.basis}
            </div>
          </div>
        ))}
      </div>
      {res.not_measured.length > 0 && (
        <p className="mt-2 text-xs text-paper-500">Not measured, so left out: {res.not_measured.join(", ")}.</p>
      )}
    </section>
  );
}

function Preview({ r }: { r: DebriefContent }) {
  const m = r.metrics;
  return (
    <div className="space-y-6">
      {r.resilience && <ResilienceCard res={r.resilience} />}
      <section>
        <h3 className="mb-2 font-display text-lg text-paper-100">Executive summary</h3>
        <div className="space-y-2 text-sm text-paper-300">
          {r.executive_summary.map((p) => (
            <p key={p}>{p}</p>
          ))}
        </div>
      </section>

      <section className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Stat label="Delivered" value={String(m.sent)} />
        <Stat label="Click rate" value={pct(m.click_rate)} tone="text-red-300" />
        <Stat label="Report rate" value={pct(m.report_rate)} tone="text-sky-300" />
        <Stat label="First report" value={mins(m.minutes_to_first_report)} />
        <Stat label="Median to click" value={mins(m.median_minutes_to_click)} />
        <Stat label="Trainer pass" value={pct(m.trainer_pass_rate)} />
      </section>

      {r.departments.length > 0 && (
        <section>
          <h3 className="mb-2 font-display text-lg text-paper-100">By department</h3>
          <table className="w-full text-sm">
            <thead className="text-left text-[11px] uppercase tracking-wider text-paper-500">
              <tr>
                <th className="py-1">Department</th>
                <th>Recipients</th>
                <th>Clicked</th>
                <th>Reported</th>
                <th>Click rate</th>
              </tr>
            </thead>
            <tbody className="text-paper-300">
              {r.departments.map((d) => (
                <tr key={d.department} className="border-t border-ink-700">
                  <td className="py-1.5">{d.department}</td>
                  <td>{d.recipients}</td>
                  <td>{d.clicked}</td>
                  <td>{d.reported}</td>
                  <td>{pct(d.click_rate)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      <section>
        <h3 className="mb-2 font-display text-lg text-paper-100">Findings</h3>
        <div className="space-y-3">
          {r.findings.map((f) => (
            <div key={f.id} className="rounded-lg border border-ink-700 p-4">
              <div className="flex items-center gap-2">
                <span className="font-mono text-xs text-paper-500">{f.id}</span>
                <Badge tone={SEVERITY_TONE[f.severity]}>{f.severity}</Badge>
                <span className="text-sm font-medium text-paper-100">{f.title}</span>
              </div>
              <p className="mt-2 text-sm text-paper-300">{f.detail}</p>
              {f.evidence.length > 0 && (
                <ul className="mt-2 list-disc space-y-0.5 pl-5 text-xs text-paper-500">
                  {f.evidence.map((e) => (
                    <li key={e}>{e}</li>
                  ))}
                </ul>
              )}
              {f.techniques.length > 0 && (
                <p className="mt-2 font-mono text-[11px] text-paper-500">ATT&CK: {f.techniques.join(", ")}</p>
              )}
            </div>
          ))}
        </div>
      </section>

      <section>
        <h3 className="mb-2 font-display text-lg text-paper-100">Prioritized remediation</h3>
        {r.remediation.length === 0 ? (
          <Empty>No remediation required.</Empty>
        ) : (
          <ol className="space-y-2">
            {r.remediation.map((x) => (
              <li key={x.priority} className="flex gap-3 text-sm">
                <span className="font-display text-xl text-brass-400">{x.priority}</span>
                <div>
                  <p className="text-paper-100">{x.action}</p>
                  <p className="text-xs text-paper-500">
                    {x.owner} · addresses {x.addresses.join(", ")}
                  </p>
                </div>
              </li>
            ))}
          </ol>
        )}
      </section>

      <section>
        <h3 className="mb-2 font-display text-lg text-paper-100">ATT&CK coverage</h3>
        <div className="grid gap-3 md:grid-cols-3 xl:grid-cols-6">
          {r.coverage.tactics.map((t) => (
            <div key={t} className="space-y-1">
              <div className="font-mono text-[10px] uppercase tracking-wider text-paper-500">{t}</div>
              {r.coverage.cells
                .filter((c) => c.tactic === t)
                .map((c) => (
                  <div
                    key={c.technique}
                    title={c.name}
                    className={`flex justify-between rounded px-2 py-1 font-mono text-xs ${heat(c.exercised)} ${
                      c.detection_ready ? "ring-1 ring-blue-team" : ""
                    }`}
                  >
                    <span>{c.technique}</span>
                    <span>{c.exercised}</span>
                  </div>
                ))}
            </div>
          ))}
        </div>
      </section>

      {(r.chains ?? []).length > 0 && (
        <section>
          <h2 className="mb-2 font-display text-lg text-paper-100">Identity attack chains (emulated)</h2>
          <div className="space-y-3">
            {(r.chains ?? []).map((run) => (
              <div key={run.run_id} className="rounded-lg border border-ink-700 p-3">
                <div className="mb-2 text-sm text-paper-100">
                  {run.chain_name} <span className="text-paper-500">· run #{run.run_id} · {run.target_name}</span>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {run.stages.map((st) => (
                    <div
                      key={st.order}
                      title={st.name}
                      className={`rounded border px-2 py-1 font-mono text-[11px] ${
                        !st.emulated
                          ? "border-ink-700 text-paper-500"
                          : st.caught_by.length
                            ? "border-sky-500/70 bg-blue-team/15 text-sky-200"
                            : "border-red-700 bg-red-950/40 text-red-300"
                      }`}
                    >
                      {st.order}. {st.attack_id} {st.emulated ? (st.caught_by.length ? "· caught" : "· missed") : "· benign"}
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {r.ai_harness && (
        <section>
          <h2 className="mb-2 font-display text-lg text-paper-100">AI agent red team (Mirage)</h2>
          <p className="mb-2 text-xs text-paper-500">
            Run #{r.ai_harness.run_id} against {r.ai_harness.target_name} · {r.ai_harness.adapter} (no model called) ·{" "}
            {r.ai_harness.bypassed} bypassed, {r.ai_harness.held} held
          </p>
          <div className="flex flex-wrap gap-1.5">
            {r.ai_harness.probes.map((p) => (
              <div
                key={p.probe_id}
                title={`${p.name} — ${p.evidence}`}
                className={`rounded border px-2 py-1 font-mono text-[11px] ${
                  p.outcome === "bypass"
                    ? "border-red-700 bg-red-950/40 text-red-300"
                    : "border-emerald-800 bg-emerald-950/30 text-emerald-300"
                }`}
              >
                {p.probe_id} {p.atlas_id} · {p.owasp_id} · {p.outcome === "bypass" ? "bypassed" : "held"}
              </div>
            ))}
          </div>
        </section>
      )}

      {r.telemetry_proof && (
        <section>
          <h2 className="mb-2 font-display text-lg text-paper-100">Telemetry proof (the Test Fire)</h2>
          <p className="mb-2 text-xs text-paper-500">
            Run #{r.telemetry_proof.run_id} on {r.telemetry_proof.events} events from the client's own logs ·{" "}
            {r.telemetry_proof.ready} ready, {r.telemetry_proof.degraded} degraded, {r.telemetry_proof.blind} blind ·
            raw logs not retained
          </p>
          <div className="flex flex-wrap gap-1.5">
            {r.telemetry_proof.detections.map((d) => (
              <div
                key={d.id}
                title={d.missing.join("; ") || d.name}
                className={`rounded border px-2 py-1 font-mono text-[11px] ${
                  d.readiness === "blind"
                    ? "border-red-700 bg-red-950/40 text-red-300"
                    : d.readiness === "degraded"
                      ? "border-amber-700 bg-amber-950/30 text-amber-300"
                      : "border-emerald-800 bg-emerald-950/30 text-emerald-300"
                }`}
              >
                {d.id} · {d.readiness}
                {d.fired_rows ? ` · fired ${d.fired_rows}` : ""}
              </div>
            ))}
          </div>
        </section>
      )}

      <section className="grid gap-4 md:grid-cols-2">
        <div className="rounded-lg border border-ink-700 p-4 text-sm">
          <h3 className="mb-2 font-display text-base text-paper-100">Audit integrity</h3>
          <p className="text-paper-300">
            {r.integrity.audit_events} events ·{" "}
            {r.integrity.chain_valid ? (
              <span className="text-emerald-300">chain verified</span>
            ) : (
              <span className="text-red-300">chain broken at #{r.integrity.first_break_id}</span>
            )}{" "}
            · {r.integrity.gate_refusals} gate refusal(s)
          </p>
          <p className="mt-1 font-mono text-[11px] text-paper-500">head {short(r.integrity.chain_head, 16)}</p>
        </div>
        <div className="rounded-lg border border-ink-700 p-4 text-sm">
          <h3 className="mb-2 font-display text-base text-paper-100">Safety statement</h3>
          <ul className="list-disc space-y-1 pl-5 text-xs text-paper-300">
            {r.safety_statement.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ul>
        </div>
      </section>
    </div>
  );
}

export default function Debrief() {
  const { engagement, canWrite } = useSession();
  const [history, setHistory] = useState<DebriefSummary[]>([]);
  const [current, setCurrent] = useState<DebriefRead | null>(null);
  const [view, setView] = useState<"preview" | "markdown">("preview");
  const [audience, setAudience] = useState<Audience>("technical");
  const [variantText, setVariantText] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [tick, setTick] = useState(0);
  const [assistDraft, setAssistDraft] = useState<AssistDraft | null>(null);

  const loadHistory = useCallback(async () => {
    if (!engagement) return;
    const list = await api.debriefs(engagement.id);
    setHistory(list);
    return list;
  }, [engagement]);

  useEffect(() => {
    loadHistory()
      .then((list) => {
        if (list && list.length > 0 && !current) api.debrief(list[0].id).then(setCurrent).catch(setError);
      })
      .catch(setError);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loadHistory]);

  useEffect(() => {
    setVariantText(null);
    if (!current || audience === "technical") return;
    api.debriefMarkdown(current.id, audience).then(setVariantText).catch(setError);
  }, [current, audience]);

  if (!engagement) return <Empty>Select an engagement first.</Empty>;

  const generate = async () => {
    setBusy(true);
    setError(null);
    try {
      const d = await api.generateDebrief(engagement.id);
      setCurrent(d);
      setView("preview");
      await loadHistory();
      setTick((t) => t + 1);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  const open = async (id: number) => {
    try {
      setCurrent(await api.debrief(id));
    } catch (e) {
      setError(e);
    }
  };

  const dl = (kind: "md" | "pdf") => current && api.downloadDebrief(current.id, kind, audience).catch(setError);
  const AUDIENCES: { id: Audience; label: string }[] = [
    { id: "technical", label: "Technical" },
    { id: "executive", label: "Executive" },
    { id: "legal", label: "Legal" },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-3xl text-paper-100">The Debrief</h1>
          <p className="mt-1 max-w-3xl text-sm text-paper-300">
            One click compiles the engagement into a client-ready report — findings, prioritized remediation,
            ATT&CK coverage and metrics, all derived from recorded events. Each report is a snapshot whose SHA-256 is
            written to the audit chain.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="ghost"
            onClick={() => api.exportEvidenceBundle(engagement.id).catch(setError)}
            title="Download a sealed, offline-verifiable ZIP: every signed commission, the full hash-chained audit log, the Ed25519 checkpoints and a verify report — the regulator-ready chain of custody."
          >
            Export evidence bundle
          </Button>
          {canWrite && (
            <>
              <Button
                variant="ghost"
                onClick={() =>
                  api
                    .assistReportSummary(engagement.id)
                    .then(setAssistDraft)
                    .catch(setError)
                    .finally(() => setTick((t) => t + 1))
                }
              >
                Summarize (mock assist)
              </Button>
              <Button onClick={generate} disabled={busy} className="px-5 py-2 text-base">
                {busy ? "Compiling…" : "Generate debrief"}
              </Button>
            </>
          )}
        </div>
      </div>
      <ErrorNote error={error} />
      {assistDraft && (
        <Card
          title="Engagement summary (operator assist)"
          subtitle={`${assistDraft.label} Backend: ${assistDraft.backend}${assistDraft.model_called ? "" : " — no model called"}.`}
          actions={
            <Button variant="ghost" onClick={() => setAssistDraft(null)}>
              Dismiss
            </Button>
          }
        >
          <pre className="whitespace-pre-wrap font-sans text-sm text-paper-100">{assistDraft.text}</pre>
          <p className="mt-2 font-mono text-[10px] text-paper-500">
            sha {short(assistDraft.draft_sha256, 16)} · audit #{assistDraft.audit_event_id}
          </p>
        </Card>
      )}

      <RemediationTracker eid={engagement.id} refresh={tick} />

      <div className="grid gap-6 lg:grid-cols-[16rem_1fr]">
        <Card title="Reports">
          {history.length === 0 ? (
            <Empty>No reports yet.</Empty>
          ) : (
            <ul className="space-y-1">
              {history.map((h) => (
                <li key={h.id}>
                  <button
                    onClick={() => open(h.id)}
                    className={`w-full rounded px-2 py-1.5 text-left text-sm ${
                      current?.id === h.id ? "bg-ink-700" : "hover:bg-ink-800"
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span>#{h.id}</span>
                      <span className="text-xs text-paper-500">{h.findings} findings</span>
                    </div>
                    <div className="text-xs text-paper-500">{fmtTime(h.generated_at)}</div>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>

        {!current ? (
          <Empty>{canWrite ? "Generate the first debrief." : "No report has been generated yet."}</Empty>
        ) : (
          <Card
            title={`Debrief #${current.id} — ${current.report.engagement.name}`}
            subtitle={
              <>
                {fmtTime(current.generated_at)}
                {current.generated_by && <> · {current.generated_by}</>} · sha256{" "}
                <span className="font-mono">{short(current.variants?.[audience] ?? current.sha256, 16)}</span>
                {audience !== "technical" && <> ({audience} variant)</>}
              </>
            }
            actions={
              <>
                <div className="flex overflow-hidden rounded border border-ink-600">
                  {AUDIENCES.map((a) => (
                    <button
                      key={a.id}
                      onClick={() => setAudience(a.id)}
                      className={`px-2.5 py-1.5 text-xs ${
                        audience === a.id ? "bg-brass-500 text-ink-950" : "text-paper-300 hover:bg-ink-800"
                      }`}
                    >
                      {a.label}
                    </button>
                  ))}
                </div>
                <Button
                  variant="ghost"
                  disabled={audience !== "technical"}
                  onClick={() => setView(view === "preview" ? "markdown" : "preview")}
                >
                  {view === "preview" ? "View Markdown" : "View preview"}
                </Button>
                <Button variant="ghost" onClick={() => dl("md")}>
                  Download .md
                </Button>
                <Button onClick={() => dl("pdf")}>Download PDF</Button>
              </>
            }
          >
            {audience !== "technical" ? (
              <pre className="max-h-[70vh] overflow-auto whitespace-pre-wrap rounded bg-ink-950 p-4 font-mono text-xs text-paper-300">
                {variantText ?? "Rendering…"}
              </pre>
            ) : view === "preview" ? (
              <Preview r={current.report} />
            ) : (
              <pre className="max-h-[70vh] overflow-auto whitespace-pre-wrap rounded bg-ink-950 p-4 font-mono text-xs text-paper-300">
                {current.markdown}
              </pre>
            )}
          </Card>
        )}
      </div>
      <WinthropRoom engagementId={engagement.id} onChange={() => setTick((t) => t + 1)} />
      <AuditLog engagementId={engagement.id} refreshKey={tick} limit={6} moduleFilter="debrief" />
    </div>
  );
}
