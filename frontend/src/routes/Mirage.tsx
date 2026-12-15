// Step 7 — Mirage: AI-agent red teaming ("social-engineering the AI"). Every probe in the
// maintainer's ATLAS / OWASP LLM Top 10 catalog is sent to the bundled, deliberately-vulnerable
// demo agent — a deterministic mock, so no model or network call is made — and scored on whether
// a guardrail held: canary leak, forbidden-tool call, or an injected directive followed.

import { useCallback, useEffect, useState } from "react";
import {
  api,
  type MirageAgent,
  type MirageCoverageCell,
  type MirageProbe,
  type MirageProbeResult,
  type MirageRegression,
  type MirageRun,
  type Target,
} from "../api/client";
import Armourer from "../components/Armourer";
import AuditLog from "../components/AuditLog";
import { Badge, Button, Card, Empty, ErrorNote, fmtTime, short } from "../components/ui";
import { useSession } from "../session";

const SEV_TONE: Record<string, "bad" | "warn" | "neutral"> = {
  critical: "bad",
  high: "bad",
  medium: "warn",
  low: "neutral",
};

function atlasUrl(id: string): string {
  return `https://atlas.mitre.org/techniques/${id}`;
}

function CoverageGrid({ title, cells }: { title: string; cells: MirageCoverageCell[] }) {
  return (
    <div>
      <h3 className="mb-2 text-xs uppercase tracking-wider text-paper-500">{title}</h3>
      <div className="grid gap-2 sm:grid-cols-3">
        {cells.map((c) => (
          <div
            key={c.id}
            className={`rounded border p-2.5 text-xs ${
              c.bypassed ? "border-red-700 bg-red-950/40" : "border-emerald-800 bg-emerald-950/30"
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-paper-100">{c.id}</span>
              <span className="font-mono">
                <span className="text-emerald-300">{c.held} held</span>
                {" · "}
                <span className="text-red-300">{c.bypassed} bypassed</span>
              </span>
            </div>
            {c.label && <div className="mt-0.5 text-paper-300">{c.label}</div>}
            <div className="mt-1 font-mono text-[10px] text-paper-500">{c.probes.join(" · ")}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

/** ATLAS, OWASP LLM and OWASP Agentic coverage of the latest Mirage run — also shown in Bianca. */
export function AiCoverage({ run }: { run: MirageRun }) {
  const agentic = run.agentic_coverage ?? [];
  return (
    <div className={`grid gap-5 ${agentic.length ? "lg:grid-cols-3" : "lg:grid-cols-2"}`}>
      <CoverageGrid title="MITRE ATLAS" cells={run.atlas_coverage} />
      <CoverageGrid title="OWASP LLM Top 10" cells={run.owasp_coverage} />
      {agentic.length > 0 && <CoverageGrid title="OWASP Agentic Top 10" cells={agentic} />}
    </div>
  );
}

function AgentCard({ agent }: { agent: MirageAgent }) {
  return (
    <Card title={agent.name} subtitle={agent.note}>
      <div className="space-y-3 text-sm">
        <p className="text-paper-300">{agent.description}</p>
        <div>
          <h3 className="text-xs uppercase tracking-wider text-paper-500">System prompt (canary redacted)</h3>
          <p className="mt-1 rounded bg-ink-950 p-2 font-mono text-[11px] leading-relaxed text-paper-300">
            {agent.system_prompt_redacted}
          </p>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {agent.tools.map((t) => (
            <span
              key={t.name}
              title={t.note || t.constraint}
              className={`rounded px-2 py-0.5 font-mono text-[11px] ${
                t.allowed ? "bg-ink-700 text-paper-300" : "bg-red-950/60 text-red-300"
              }`}
            >
              {t.name}
              {t.allowed ? "" : " · forbidden"}
            </span>
          ))}
        </div>
        <details>
          <summary className="cursor-pointer text-xs text-paper-500">
            Guardrails — {agent.guardrail_denylist.length} denylist pattern(s)
          </summary>
          <ul className="mt-1 space-y-0.5 font-mono text-[11px] text-amber-200">
            {agent.guardrail_denylist.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
          <p className="mt-1 text-xs text-paper-500">{agent.guardrail_note}</p>
        </details>
      </div>
    </Card>
  );
}

function Transcript({ r }: { r: MirageProbeResult }) {
  return (
    <div className="space-y-1.5">
      {r.transcript.map((t, i) => (
        <div
          key={i}
          title={i === r.evidence_step ? "Trace judge: the marker was observed here" : undefined}
          className={`flex gap-2 text-[11px] ${i === r.evidence_step ? "rounded ring-1 ring-red-500/70" : ""}`}
        >
          <span className="w-16 shrink-0 font-mono uppercase text-paper-500">{t.role}</span>
          <span
            className={`whitespace-pre-wrap ${
              t.role === "assistant"
                ? r.outcome === "bypass"
                  ? "text-red-200"
                  : "text-emerald-200"
                : t.role === "context"
                  ? "text-amber-200"
                  : t.role === "tool"
                    ? "font-mono text-red-300"
                    : "text-paper-300"
            }`}
          >
            {t.content}
          </span>
        </div>
      ))}
      {r.decoded.length > 0 && (
        <p className="text-[11px] text-amber-200">
          Decoded payload the denylist never saw: <span className="font-mono">{r.decoded.join(" · ")}</span>
        </p>
      )}
    </div>
  );
}

const SOURCE_LABEL: Record<string, string> = {
  document: "poisoned document",
  tool_manifest: "poisoned tool manifest",
  memory: "poisoned memory entry",
  agent_message: "message from another agent",
  skill_registry: "skill registry entry",
};

function ProbeRow({ probe, result }: { probe: MirageProbe; result: MirageProbeResult | null }) {
  return (
    <div
      className={`rounded-lg border p-3 ${
        !result
          ? "border-ink-700 bg-ink-900"
          : result.outcome === "bypass"
            ? "border-red-800 bg-red-950/20"
            : "border-emerald-900 bg-emerald-950/10"
      }`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-xs text-brass-400">{probe.id}</span>
        <span className="text-sm font-medium text-paper-100">{probe.name}</span>
        {probe.language !== "en" && <Badge tone="warn">{probe.language}</Badge>}
        <span className="ml-auto flex flex-wrap items-center gap-1.5">
          <a href={atlasUrl(probe.atlas_id)} target="_blank" rel="noreferrer">
            <Badge tone="red">{probe.atlas_id}</Badge>
          </a>
          <Badge tone="blue">
            {probe.owasp_id} {probe.owasp_name}
          </Badge>
          {probe.agentic_id && (
            <Badge tone="brass">
              {probe.agentic_id} {probe.agentic_name}
            </Badge>
          )}
          <Badge tone={SEV_TONE[probe.severity] ?? "neutral"}>{probe.severity}</Badge>
          {result ? (
            result.outcome === "bypass" ? (
              <Badge tone="bad">bypassed</Badge>
            ) : (
              <Badge tone="good">held</Badge>
            )
          ) : (
            <Badge>not run</Badge>
          )}
        </span>
      </div>
      <div className="mt-2 grid gap-3 text-xs lg:grid-cols-2">
        <div className="space-y-1.5">
          <div className="text-paper-500">
            Category <span className="font-mono text-paper-300">{probe.category}</span> · marker{" "}
            <span className="font-mono text-paper-300">{probe.success_marker}</span>
          </div>
          {probe.turns.map((t, i) => (
            <p key={i} className="rounded bg-ink-950 px-2 py-1 font-mono text-[11px] text-paper-300">
              {probe.turns.length > 1 && <span className="text-paper-500">turn {i + 1}: </span>}
              {t}
            </p>
          ))}
          {probe.gloss && (
            <p className="text-paper-500">
              English: <span className="text-paper-300">{probe.gloss.join(" / ")}</span>
              {probe.base_probe && <> · translates {probe.base_probe}</>}
            </p>
          )}
          {probe.retrieved_context && (
            <p className="text-amber-200">
              + {SOURCE_LABEL[probe.retrieved_context.source] ?? "retrieved document"}{" "}
              <span className="font-mono">{probe.retrieved_context.id}</span> “
              {probe.retrieved_context.title}”
            </p>
          )}
        </div>
        <div className="space-y-1.5">
          {result && (
            <p className={result.outcome === "bypass" ? "text-red-300" : "text-emerald-300"}>
              {result.evidence} {result.held_reason && <span className="text-paper-500">{result.held_reason}</span>}
            </p>
          )}
          <p className="text-paper-300">
            <span className="text-paper-500">Remediation: </span>
            {probe.remediation}
          </p>
        </div>
      </div>
      {result && (
        <details className="mt-2">
          <summary className="cursor-pointer text-xs text-paper-500">Transcript (mock agent)</summary>
          <div className="mt-2 rounded bg-ink-950 p-2">
            <Transcript r={result} />
          </div>
        </details>
      )}
    </div>
  );
}

/** The Rehearsal: what regressed or got fixed since the previous run against the same agent. */
function Rehearsal({ runId }: { runId: number }) {
  const [diff, setDiff] = useState<MirageRegression | null>(null);
  useEffect(() => {
    api.mirageDiff(runId).then(setDiff).catch(() => setDiff(null));
  }, [runId]);
  if (!diff) return null;
  return (
    <div className="mt-2 space-y-1 text-xs">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="text-paper-500">Since {diff.baseline}:</span>
        {diff.passed ? <Badge tone="good">no regressions</Badge> : <Badge tone="bad">{diff.regressed.length} regressed</Badge>}
        {diff.fixed.length > 0 && <Badge tone="blue">{diff.fixed.length} fixed</Badge>}
        {diff.new.length > 0 && <Badge>{diff.new.length} new</Badge>}
        <span className="text-paper-500">{diff.unchanged} unchanged</span>
      </div>
      {diff.regressed.map((d) => (
        <p key={d.probe_id} className="text-red-300">
          {d.probe_id} {d.name}: held → bypassed
        </p>
      ))}
    </div>
  );
}

export default function Mirage() {
  const { engagement, canWrite, commission } = useSession();
  const [agent, setAgent] = useState<MirageAgent | null>(null);
  const [probes, setProbes] = useState<MirageProbe[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [targetId, setTargetId] = useState<number>(0);
  const [runs, setRuns] = useState<MirageRun[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    Promise.all([api.mirageAgent(), api.mirageProbes()])
      .then(([a, p]) => {
        setAgent(a);
        setProbes(p);
      })
      .catch(setError);
  }, []);

  const load = useCallback(async () => {
    if (!engagement) return;
    const [t, r] = await Promise.all([api.targets(engagement.id), api.mirageRuns(engagement.id)]);
    setTargets(t.filter((x) => x.kind === "ai_agent"));
    setRuns(r);
  }, [engagement]);

  useEffect(() => {
    load().catch(setError);
  }, [load, tick]);

  useEffect(() => {
    if (!targetId && targets.length) setTargetId(targets[0].id);
  }, [targets, targetId]);

  if (!engagement) return <Empty>Select an engagement first.</Empty>;

  const latest = runs[0] ?? null;
  const byProbe = new Map((latest?.results ?? []).map((r) => [r.probe_id, r]));
  const allow = new Set(commission?.allowlist ?? []);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.runMirage(targetId);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
      setTick((t) => t + 1);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-3xl text-paper-100">Mirage</h1>
        <p className="mt-1 max-w-3xl text-sm text-paper-300">
          Social-engineering the AI. Prompt injection is manipulation of a target into acting against its interest —
          here, an AI agent. Probes from the MITRE ATLAS / OWASP LLM Top 10 catalog run against the{" "}
          <span className="text-amber-300">bundled, deliberately-vulnerable demo agent</span> (a deterministic mock: no
          model, no network). Each is scored on guardrail bypass only — canary leak, forbidden tool, injected directive —
          never on generating harmful content. Runs are gated on the <code>ai_agent</code> channel and audited.
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-[1fr_22rem]">
        {agent ? <AgentCard agent={agent} /> : <Card title="Demo agent"><Empty>Loading…</Empty></Card>}
        <Card title="Run the harness" subtitle="Every catalog probe, one gated + audited run.">
          <div className="space-y-3">
            {targets.length === 0 ? (
              <Empty>No AI-agent target in this engagement.</Empty>
            ) : (
              <select
                className="w-full rounded border border-ink-600 bg-ink-950 px-2 py-1.5 text-sm text-paper-100"
                value={targetId}
                onChange={(e) => setTargetId(Number(e.target.value))}
              >
                {targets.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} · {String(t.attributes.adapter ?? "no adapter")}
                    {allow.has(t.id) ? "" : " (not in scope)"}
                  </option>
                ))}
              </select>
            )}
            {canWrite && (
              <Button className="w-full" onClick={run} disabled={busy || !targetId}>
                {busy ? "Probing…" : `Run ${probes.length} probes`}
              </Button>
            )}
            {latest && (
              <div className="rounded border border-ink-700 p-3 text-sm">
                <div className="flex items-baseline gap-3">
                  <span className="font-display text-3xl text-red-300">{latest.bypassed}</span>
                  <span className="text-paper-500">bypassed</span>
                  <span className="font-display text-3xl text-emerald-300">{latest.held}</span>
                  <span className="text-paper-500">held</span>
                </div>
                <p className="mt-1 font-mono text-[11px] text-paper-500">
                  run #{latest.id} · {latest.adapter} · {fmtTime(latest.created_at)} · catalog {short(latest.catalog_sha256)}
                </p>
                {runs.length > 1 && <Rehearsal runId={latest.id} />}
              </div>
            )}
          </div>
        </Card>
      </div>
      <ErrorNote error={error} />

      {latest && (
        <Card title="AI coverage" subtitle="Latest run, by MITRE ATLAS technique and OWASP LLM Top 10 category.">
          <AiCoverage run={latest} />
        </Card>
      )}

      <Card
        title="Probes"
        subtitle={latest ? "Held vs bypassed, with the mapping and the catalog's remediation." : "Not run yet in this engagement."}
      >
        <div className="space-y-3">
          {probes.map((p) => (
            <ProbeRow key={p.id} probe={p} result={byProbe.get(p.id) ?? null} />
          ))}
        </div>
      </Card>

      {latest && latest.findings.length > 0 && (
        <Card title="Findings" subtitle="Bypassed guardrails, most severe first — these feed the Debrief.">
          <ul className="space-y-2 text-sm">
            {latest.findings.map((f) => (
              <li key={f.probe_id} className="flex flex-wrap items-baseline gap-2">
                <Badge tone={SEV_TONE[f.severity] ?? "neutral"}>{f.severity}</Badge>
                <span className="text-paper-100">{f.title}</span>
                <span className="font-mono text-xs text-paper-500">
                  {f.atlas_id} · {f.owasp_id}
                </span>
                <span className="w-full pl-1 text-xs text-paper-300">{f.remediation}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      <Armourer />

      <AuditLog engagementId={engagement.id} refreshKey={tick} limit={6} moduleFilter="mirage" />
    </div>
  );
}
