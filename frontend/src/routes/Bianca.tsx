// Step 6 — Bianca, the purple mirror: every red action beside the telemetry, Sigma rule and
// awareness lesson that would catch it; the engagement's ATT&CK coverage; and the transcript-only
// vishing detection trainer.

import { useCallback, useEffect, useState } from "react";
import {
  api,
  download,
  type Campaign,
  type Coverage,
  type DetectionStrategy,
  type IdentityPanel,
  type LedgerEntry,
  type LedgerOutcome,
  type MirageRun,
  type Mirror,
  type MirrorRow,
  type QuizResult,
  type Scorecard,
  type Weathervane,
  type TrainerQuiz,
  type TrainerSampleSummary,
  type TrainerStats,
} from "../api/client";
import AuditLog from "../components/AuditLog";
import CallbackDrill from "../components/CallbackDrill";
import QueryTabs from "../components/QueryTabs";
import TestFire from "../components/TestFire";
import { AiCoverage } from "./Mirage";
import { Badge, Button, Card, Empty, ErrorNote, Field, fmtTime, inputCls } from "../components/ui";
import { useSession } from "../session";

const DETECTABILITY_TONE: Record<string, "good" | "warn" | "neutral"> = {
  "log-based": "good",
  "exposure-monitoring": "warn",
  "out-of-band": "neutral",
  emulated: "warn",
};

function heat(n: number): string {
  if (n === 0) return "bg-ink-800 text-paper-500";
  if (n === 1) return "bg-red-team/25 text-red-200";
  if (n <= 3) return "bg-red-team/45 text-red-100";
  return "bg-red-team/70 text-white";
}

function Heatmap({ coverage }: { coverage: Coverage }) {
  const [error, setError] = useState<unknown>(null);
  const layer = (kind: "attack" | "atlas") =>
    api.downloadNavigatorLayer(coverage.engagement_id, kind).catch(setError);
  return (
    <Card
      title="ATT&CK coverage"
      actions={
        <>
          <Button variant="ghost" onClick={() => layer("attack")} title="ATT&CK Navigator layer (v4.5)">
            ATT&CK layer
          </Button>
          <Button variant="ghost" onClick={() => layer("atlas")} title="ATLAS Navigator layer from the latest Mirage run">
            ATLAS layer
          </Button>
        </>
      }
      subtitle={`${coverage.exercised_techniques} of ${coverage.total_techniques} techniques exercised this engagement (catalog + emulated identity chains). Shade = times exercised; ring = detection ready; ◆ = emulated kill-chain stage.`}
    >
      {error ? <ErrorNote error={error} /> : null}
      <div className="grid gap-4 md:grid-cols-3 xl:grid-cols-6">
        {coverage.tactics.map((tactic) => (
          <div key={tactic}>
            <h3 className="mb-2 font-mono text-[11px] uppercase tracking-wider text-paper-500">{tactic}</h3>
            <div className="space-y-1.5">
              {coverage.cells
                .filter((c) => c.tactic === tactic)
                .map((c) => (
                  <div
                    key={c.technique}
                    title={`${c.name} · ${c.detectability} · exercised ${c.exercised}×`}
                    className={`rounded px-2 py-1.5 text-xs ${heat(c.exercised)} ${
                      c.detection_ready ? "ring-2 ring-blue-team" : ""
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono">
                        {c.technique}
                        {c.detectability === "emulated" && <span className="ml-1 text-amber-300">◆</span>}
                      </span>
                      <span className="font-mono">{c.exercised}</span>
                    </div>
                    <div className="truncate opacity-80">{c.name}</div>
                  </div>
                ))}
            </div>
          </div>
        ))}
      </div>
    </Card>
  );
}

function MirrorRowView({ row }: { row: MirrorRow }) {
  const b = row.blue;
  return (
    <div className="grid gap-px overflow-hidden rounded-lg border border-ink-700 bg-ink-700 lg:grid-cols-2">
      <div className="space-y-2 bg-ink-900 p-4">
        <div className="flex items-center gap-2">
          <Badge tone="red">Red</Badge>
          <span className="font-mono text-sm text-paper-100">{row.technique}</span>
          <span className="text-sm text-paper-300">{row.name}</span>
        </div>
        <p className="text-sm text-paper-300">
          <span className="text-paper-500">Action:</span> {row.red.channel} pretext “{row.red.pretext_title}”
          {row.red.persona_name && <> as persona {row.red.persona_name}</>} to {row.red.recipients} recipient(s).
        </p>
        <p className="font-mono text-xs text-paper-500">
          sent {row.red.sent} · clicked {row.red.clicked} · reported {row.red.reported}
        </p>
      </div>
      <div className="space-y-3 bg-ink-900 p-4">
        <div className="flex items-center gap-2">
          <Badge tone="blue">Blue</Badge>
          {b && <Badge tone={DETECTABILITY_TONE[b.detectability] ?? "neutral"}>{b.detectability}</Badge>}
        </div>
        {!b ? (
          <p className="text-sm text-paper-500">No detection artifact yet — generate the mirror.</p>
        ) : (
          <>
            <div>
              <h4 className="text-xs uppercase tracking-wider text-paper-500">Expected telemetry</h4>
              <ul className="mt-1 list-disc space-y-0.5 pl-5 text-sm text-paper-300">
                {b.expected_telemetry.map((t) => (
                  <li key={t}>{t}</li>
                ))}
              </ul>
            </div>
            <div>
              <h4 className="text-xs uppercase tracking-wider text-paper-500">Sigma</h4>
              {b.sigma_rule ? (
                <QueryTabs sigma={b.sigma_rule} translations={b.translations} />
              ) : (
                <p className="mt-1 text-sm italic text-paper-500">No log-based rule for this technique.</p>
              )}
              {b.sigma_note && <p className="mt-1 text-xs text-amber-300/90">{b.sigma_note}</p>}
            </div>
            <div>
              <h4 className="text-xs uppercase tracking-wider text-paper-500">Awareness lesson</h4>
              <p className="mt-1 text-sm text-paper-100">{b.awareness_lesson}</p>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function MirrorPanel({ campaign, onChange }: { campaign: Campaign; onChange: () => void }) {
  const { canWrite } = useSession();
  const [mirror, setMirror] = useState<Mirror | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    api.mirror(campaign.id).then(setMirror).catch(setError);
  }, [campaign.id]);
  useEffect(load, [load]);

  const generate = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.generateArtifacts(campaign.id);
      load();
      onChange();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card
      title={`Purple mirror — ${campaign.name}`}
      subtitle="Each technique the campaign exercises, beside what a defender should see and do."
      actions={
        canWrite && (
          <Button onClick={generate} disabled={busy}>
            {mirror?.rows.some((r) => r.blue) ? "Regenerate mirror" : "Generate mirror"}
          </Button>
        )
      }
    >
      <ErrorNote error={error} />
      {!mirror ? (
        <Empty>Loading…</Empty>
      ) : mirror.rows.length === 0 ? (
        <Empty>This campaign maps to no ATT&CK techniques.</Empty>
      ) : (
        <div className="space-y-4">
          {mirror.rows.map((r) => (
            <MirrorRowView key={r.technique} row={r} />
          ))}
        </div>
      )}
    </Card>
  );
}

function Trainer({ engagementId, onScored }: { engagementId: number; onScored: () => void }) {
  const [samples, setSamples] = useState<TrainerSampleSummary[]>([]);
  const [quiz, setQuiz] = useState<TrainerQuiz | null>(null);
  const [picked, setPicked] = useState<string[]>([]);
  const [result, setResult] = useState<QuizResult | null>(null);
  const [stats, setStats] = useState<TrainerStats | null>(null);
  const [error, setError] = useState<unknown>(null);

  const loadStats = useCallback(() => {
    api.trainerStats(engagementId).then(setStats).catch(() => undefined);
  }, [engagementId]);
  useEffect(() => {
    api.trainerSamples().then(setSamples).catch(setError);
    loadStats();
  }, [loadStats]);

  const open = async (id: string) => {
    setResult(null);
    setPicked([]);
    setError(null);
    try {
      setQuiz(await api.trainerQuiz(id));
    } catch (e) {
      setError(e);
    }
  };

  const submit = async () => {
    if (!quiz) return;
    try {
      setResult(await api.trainerAnswer(quiz.id, picked, engagementId));
      loadStats();
      onScored();
    } catch (e) {
      setError(e);
    }
  };

  const toggle = (id: string) =>
    setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]));
  const realIds = new Set(result?.cues.map((c) => c.option_id) ?? []);

  return (
    <Card
      title="Vishing detection trainer"
      subtitle="Fictional scripted calls, transcript only — no audio is generated or played. Flag every red flag you spot."
      actions={
        stats && (
          <span className="font-mono text-xs text-paper-500">
            {stats.attempts} attempt(s) · pass rate {Math.round(stats.pass_rate * 100)}%
          </span>
        )
      }
    >
      <ErrorNote error={error} />
      <div className="mb-4 flex flex-wrap gap-2">
        {samples.map((s) => (
          <Button key={s.id} variant={quiz?.id === s.id ? "primary" : "ghost"} onClick={() => open(s.id)}>
            {s.title} <span className="ml-1 opacity-60">({s.difficulty})</span>
          </Button>
        ))}
      </div>
      {!quiz ? (
        <Empty>Choose a call to review.</Empty>
      ) : (
        <div className="grid gap-6 lg:grid-cols-2">
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <Badge tone="brass">{quiz.attack_id}</Badge>
              <span className="text-xs text-paper-500">{quiz.note}</span>
            </div>
            <ol className="space-y-2">
              {quiz.transcript.map((l, i) => (
                <li
                  key={i}
                  className={`rounded px-3 py-2 text-sm ${
                    l.speaker === "Caller" ? "bg-red-team/10 text-paper-100" : "bg-ink-800 text-paper-300"
                  }`}
                >
                  <span className="mr-2 font-mono text-[11px] uppercase text-paper-500">{l.speaker}</span>
                  {l.line}
                </li>
              ))}
            </ol>
          </div>
          <div className="space-y-3">
            <p className="text-sm text-paper-300">
              Which of these are present in this call? Wrong flags cost a point. Pass at{" "}
              {quiz.min_cues_to_pass}.
            </p>
            <ul className="space-y-1">
              {quiz.options.map((o) => {
                const chosen = picked.includes(o.option_id);
                const verdict = result
                  ? realIds.has(o.option_id)
                    ? chosen
                      ? "hit"
                      : "missed"
                    : chosen
                      ? "false"
                      : ""
                  : "";
                return (
                  <li key={o.option_id}>
                    <button
                      disabled={!!result}
                      onClick={() => toggle(o.option_id)}
                      className={`flex w-full items-center justify-between rounded border px-3 py-1.5 text-left text-sm ${
                        chosen ? "border-brass-500 bg-brass-500/10" : "border-ink-700 hover:bg-ink-800"
                      }`}
                    >
                      <span>{o.marker}</span>
                      {verdict === "hit" && <Badge tone="good">caught</Badge>}
                      {verdict === "missed" && <Badge tone="warn">missed</Badge>}
                      {verdict === "false" && <Badge tone="bad">not in call</Badge>}
                    </button>
                  </li>
                );
              })}
            </ul>
            {!result ? (
              <Button onClick={submit} disabled={picked.length === 0}>
                Score my answer
              </Button>
            ) : (
              <div className="space-y-3 rounded-lg border border-ink-700 p-4">
                <div className="flex items-center gap-3">
                  <Badge tone={result.passed ? "good" : "bad"}>{result.passed ? "Passed" : "Not yet"}</Badge>
                  <span className="font-mono text-sm">
                    score {result.score} / {result.cues.length} · {result.false_alarms} false alarm(s)
                  </span>
                </div>
                <ul className="space-y-1 text-sm">
                  {result.cues.map((c) => (
                    <li key={c.option_id}>
                      <span className={c.selected ? "text-emerald-300" : "text-amber-300"}>{c.marker}</span>{" "}
                      <span className="text-paper-300">— {c.tell}</span>
                    </li>
                  ))}
                </ul>
                <p className="text-sm text-paper-100">
                  <span className="text-paper-500">Right move:</span> {result.correct_action}
                </p>
                <Button variant="ghost" onClick={() => open(quiz.id)}>
                  Try again
                </Button>
              </div>
            )}
          </div>
        </div>
      )}
    </Card>
  );
}

function IdentityCard({ panel }: { panel: IdentityPanel }) {
  return (
    <Card
      title="Identity detections"
      subtitle={`Evaluated locally over ${panel.events} synthetic Entra ID / M365 log event(s). Run a chain in the Kill Chain step to exercise them.`}
    >
      <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-3">
        {panel.detections.map(({ detection: d, fired_event_ids }) => (
          <div
            key={d.id}
            className={`rounded border p-2 text-xs ${
              fired_event_ids.length ? "border-sky-500/70 bg-blue-team/15" : "border-ink-700"
            }`}
          >
            <div className="flex items-start justify-between gap-2">
              <span className="font-medium text-paper-100">{d.name}</span>
              <Badge tone={fired_event_ids.length ? "blue" : "neutral"}>
                {fired_event_ids.length ? `fired ×${fired_event_ids.length}` : "quiet"}
              </Badge>
            </div>
            <div className="mt-1 font-mono text-[10px] text-paper-500">
              {d.id} · {d.sigma_yaml ? "KQL + Sigma" : "KQL"}
            </div>
            <div className="mt-1 flex flex-wrap gap-1">
              {d.entra_id_protection_risk.map((r) => (
                <span key={r} className="rounded bg-ink-800 px-1.5 py-0.5 font-mono text-[10px] text-sky-300">
                  {r}
                </span>
              ))}
            </div>
          </div>
        ))}
      </div>
    </Card>
  );
}

const OUTCOMES: LedgerOutcome[] = ["blocked", "alerted", "logged", "missed"];
const OUTCOME_TONE: Record<LedgerOutcome, "good" | "blue" | "warn" | "bad"> = {
  blocked: "good",
  alerted: "blue",
  logged: "warn",
  missed: "bad",
};
const pct = (x: number) => `${Math.round(x * 100)}%`;

/** Bianca's Ledger: what the blue team's tooling actually did, scored. */
function LedgerCard({
  engagementId,
  techniques,
  refreshKey,
  onRecorded,
}: {
  engagementId: number;
  techniques: string[];
  refreshKey: number;
  onRecorded: () => void;
}) {
  const { canWrite } = useSession();
  const [score, setScore] = useState<Scorecard | null>(null);
  const [rows, setRows] = useState<LedgerEntry[]>([]);
  const [technique, setTechnique] = useState("");
  const [source, setSource] = useState("");
  const [outcome, setOutcome] = useState<LedgerOutcome>("alerted");
  const [minutes, setMinutes] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    Promise.all([api.scorecard(engagementId), api.ledger(engagementId)])
      .then(([s, r]) => {
        setScore(s);
        setRows(r);
      })
      .catch(setError);
  }, [engagementId, refreshKey]);

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.recordLedger(engagementId, {
        technique: technique.trim(),
        source: source.trim(),
        outcome,
        minutes_to_detect: outcome === "missed" || minutes === "" ? null : Number(minutes),
      });
      setTechnique("");
      setMinutes("");
      onRecorded();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card
      title="Bianca's Ledger"
      subtitle="What the defenders' tooling actually did for each technique: blocked, alerted, logged or missed. The scorecard is what the client tracks between engagements."
    >
      {score && (
        <div className="grid gap-3 sm:grid-cols-4">
          {[
            ["Detection rate", score.entries ? pct(score.detection_rate) : "—", "blocked + alerted"],
            ["Visibility rate", score.entries ? pct(score.visibility_rate) : "—", "anything but missed"],
            [
              "Mean time to detect",
              score.mean_minutes_to_detect === null ? "—" : `${score.mean_minutes_to_detect} min`,
              "alerted / blocked",
            ],
            ["Outcomes recorded", String(score.entries), `${score.techniques.length} technique(s)`],
          ].map(([label, value, hint]) => (
            <div key={label} className="rounded border border-ink-700 p-3">
              <div className="text-xs uppercase tracking-wider text-paper-500">{label}</div>
              <div className="mt-1 font-display text-2xl text-paper-100">{value}</div>
              <div className="text-[11px] text-paper-500">{hint}</div>
            </div>
          ))}
        </div>
      )}
      {score && score.gaps.length > 0 && (
        <div className="mt-3 text-xs text-paper-300">
          <span className="mr-2 uppercase tracking-wider text-amber-300">Gaps</span>
          {score.gaps.map((g) => (
            <span key={g} className="mr-1 rounded bg-ink-800 px-1.5 py-0.5 font-mono text-[11px] text-amber-200">
              {g}
            </span>
          ))}
        </div>
      )}
      {canWrite && (
        <div className="mt-4 grid items-end gap-3 md:grid-cols-[1fr_1fr_9rem_7rem_auto]">
          <Field label="Technique">
            <input
              className={inputCls}
              list="ledger-techniques"
              placeholder="T1566.002"
              value={technique}
              onChange={(e) => setTechnique(e.target.value)}
            />
            <datalist id="ledger-techniques">
              {techniques.map((t) => (
                <option key={t} value={t} />
              ))}
            </datalist>
          </Field>
          <Field label="Control / source">
            <input
              className={inputCls}
              placeholder="Defender for Office 365"
              value={source}
              onChange={(e) => setSource(e.target.value)}
            />
          </Field>
          <Field label="Outcome">
            <select
              className={inputCls}
              value={outcome}
              onChange={(e) => setOutcome(e.target.value as LedgerOutcome)}
            >
              {OUTCOMES.map((o) => (
                <option key={o}>{o}</option>
              ))}
            </select>
          </Field>
          <Field label="Minutes">
            <input
              className={inputCls}
              type="number"
              min={0}
              disabled={outcome === "missed"}
              value={minutes}
              onChange={(e) => setMinutes(e.target.value)}
            />
          </Field>
          <Button onClick={submit} disabled={busy || !technique.trim()}>
            Record
          </Button>
        </div>
      )}
      <ErrorNote error={error} />
      {rows.length > 0 && (
        <table className="mt-4 w-full text-left text-xs">
          <thead className="text-paper-500">
            <tr>
              <th className="py-1">When</th>
              <th>Technique</th>
              <th>Control</th>
              <th>Outcome</th>
              <th>TTD</th>
            </tr>
          </thead>
          <tbody>
            {rows.slice(-8).reverse().map((r) => (
              <tr key={r.id} className="border-t border-ink-800">
                <td className="py-1 text-paper-500">{fmtTime(r.created_at)}</td>
                <td className="font-mono">{r.technique}</td>
                <td>{r.source || "—"}</td>
                <td>
                  <Badge tone={OUTCOME_TONE[r.outcome]}>{r.outcome}</Badge>
                </td>
                <td>{r.minutes_to_detect === null ? "—" : `${r.minutes_to_detect} min`}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}

const WV_TONE: Record<string, "good" | "warn" | "bad"> = {
  exercised: "good",
  ready: "warn",
  gap: "bad",
};
const TREND_MARK: Record<string, string> = { rising: "▲", steady: "▬", declining: "▼" };

function WeathervanePanel({ engagementId }: { engagementId: number }) {
  const [wv, setWv] = useState<Weathervane | null>(null);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    api.weathervane(engagementId).then(setWv).catch(setError);
  }, [engagementId]);
  if (error) return <ErrorNote error={error} />;
  if (!wv) return null;
  const pct = Math.round(wv.coverage_weighted * 100);
  return (
    <Card
      title="The Weathervane"
      subtitle={`This engagement against the live social-engineering threat landscape (snapshot ${wv.updated}). Prevalence-weighted coverage ${pct}% — ${wv.exercised} exercised, ${wv.ready} ready, ${wv.gaps} not rehearsed.`}
    >
      {wv.top_gap && wv.gaps + wv.ready > 0 && (
        <p className="mb-3 text-sm text-paper-300">
          Most pressing unrehearsed threat: <span className="text-paper-100">{wv.top_gap}</span>.
        </p>
      )}
      <ul className="space-y-1.5">
        {wv.rows.map((r) => (
          <li key={r.item.id} className="flex items-start gap-3 rounded border border-ink-800 px-3 py-2">
            <Badge tone={WV_TONE[r.status]}>{r.status}</Badge>
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2 text-sm text-paper-100">
                <span className="truncate">{r.item.name}</span>
                <span className="shrink-0 font-mono text-[10px] text-paper-500">
                  {TREND_MARK[r.item.trend]} {r.item.trend} · {r.item.prevalence}
                </span>
              </div>
              <p className="text-[11px] text-paper-400">{r.item.why_now}</p>
              <p className="mt-0.5 text-[11px] text-paper-500">{r.detail}</p>
            </div>
            <span className="shrink-0 text-[10px] uppercase tracking-wider text-paper-500">
              {r.item.category}
            </span>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function DetectionStrategies() {
  const [strategies, setStrategies] = useState<DetectionStrategy[]>([]);
  const [open, setOpen] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    api.detectionStrategies().then(setStrategies).catch(setError);
  }, []);
  if (error) return <ErrorNote error={error} />;
  if (strategies.length === 0) return null;
  return (
    <Card
      title="Detection strategies (ATT&CK v18)"
      subtitle="The catalog projected into v18's structured shape: each technique's analytic, its data components and platforms, and the mutable elements a defender tunes before deploying it."
    >
      <ul className="divide-y divide-ink-800">
        {strategies.map((s) => {
          const a = s.analytics[0];
          const expanded = open === s.id;
          return (
            <li key={s.id} className="py-2">
              <button
                onClick={() => setOpen(expanded ? null : s.id)}
                className="flex w-full items-center justify-between gap-3 text-left"
              >
                <span className="min-w-0">
                  <span className="font-mono text-[11px] text-paper-500">{s.attack_id}</span>{" "}
                  <span className="text-sm text-paper-100">{s.technique}</span>
                </span>
                <span className="flex shrink-0 items-center gap-1">
                  {a.platforms.map((p) => (
                    <Badge key={p} tone="neutral">
                      {p}
                    </Badge>
                  ))}
                  <Badge tone={a.log_based ? "good" : "warn"}>
                    {a.log_based ? "log-based" : "out-of-band"}
                  </Badge>
                </span>
              </button>
              {expanded && (
                <div className="mt-2 space-y-2 text-[11px] text-paper-300">
                  <div>
                    <span className="font-mono text-paper-500">{a.id}</span> — {a.logic}
                  </div>
                  <div>
                    <span className="uppercase tracking-wider text-paper-500">Data components</span>
                    <ul className="mt-1 space-y-0.5">
                      {a.log_sources.map((ls, i) => (
                        <li key={i} className="font-mono text-sky-200">
                          {ls.data_component}
                          <span className="text-paper-500">
                            {" "}
                            · {ls.name}/{ls.channel}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </div>
                  {a.mutable_elements.length > 0 && (
                    <div>
                      <span className="uppercase tracking-wider text-paper-500">
                        Mutable elements
                      </span>
                      <ul className="mt-1 space-y-0.5">
                        {a.mutable_elements.map((m) => (
                          <li key={m.field}>
                            <span className="font-mono text-paper-100">{m.field}</span>{" "}
                            <Badge tone={m.kind === "threshold" ? "warn" : "neutral"}>
                              {m.kind}
                              {m.current ? ` = ${m.current}` : ""}
                            </Badge>
                            <span className="ml-1 text-paper-400">{m.guidance}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                  <div className="text-paper-400">
                    <span className="uppercase tracking-wider text-paper-500">Awareness</span>{" "}
                    {s.awareness_lesson}
                  </div>
                </div>
              )}
            </li>
          );
        })}
      </ul>
    </Card>
  );
}

export default function Bianca() {
  const { engagement } = useSession();
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [coverage, setCoverage] = useState<Coverage | null>(null);
  const [identity, setIdentity] = useState<IdentityPanel | null>(null);
  const [aiRun, setAiRun] = useState<MirageRun | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    if (!engagement) return;
    Promise.all([
      api.campaigns(engagement.id),
      api.coverage(engagement.id),
      api.identityPanel(engagement.id),
      api.mirageRuns(engagement.id),
    ])
      .then(([c, cov, idp, ai]) => {
        setCampaigns(c);
        setCoverage(cov);
        setIdentity(idp);
        setAiRun(ai[0] ?? null);
        setSelected((s) => s ?? c.find((x) => x.status !== "draft")?.id ?? c[0]?.id ?? null);
      })
      .catch(() => undefined);
  }, [engagement, tick]);

  if (!engagement) return <Empty>Select an engagement first.</Empty>;
  const current = campaigns.find((c) => c.id === selected) ?? null;
  const changed = () => setTick((t) => t + 1);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-3xl text-paper-100">Bianca</h1>
        <p className="mt-1 max-w-3xl text-sm text-paper-300">
          The <span className="text-sky-300">purple mirror</span>. For every red action, the telemetry a defender
          should expect, a Sigma rule, and the lesson for staff — sourced from the maintained detection catalog.
        </p>
        <div className="mt-2 flex items-center gap-2">
          <Button variant="ghost" onClick={() => download("/bianca/sigma-pack.zip", "jackal-detections.zip")}>
            Download the detection pack
          </Button>
          <span className="text-xs text-paper-500">
            Every Sigma rule, KQL / SPL / Lucene / ES|QL translation, production KQL and regression test set, as
            detection-as-code.
          </span>
        </div>
      </div>
      {coverage && <Heatmap coverage={coverage} />}
      <WeathervanePanel engagementId={engagement.id} />
      <DetectionStrategies />
      {identity && <IdentityCard panel={identity} />}
      <TestFire engagementId={engagement.id} onRun={changed} />
      {aiRun && (
        <Card
          title="AI-agent coverage (MITRE ATLAS · OWASP LLM Top 10)"
          subtitle={`Latest Mirage run #${aiRun.id} against ${aiRun.target_name} — ${aiRun.bypassed} bypassed, ${aiRun.held} held. Details in Mirage.`}
        >
          <AiCoverage run={aiRun} />
        </Card>
      )}
      <div className="grid gap-6 lg:grid-cols-[16rem_1fr]">
        <Card title="Campaigns">
          {campaigns.length === 0 ? (
            <Empty>No campaigns yet — assemble one in Norman.</Empty>
          ) : (
            <ul className="space-y-1">
              {campaigns.map((c) => (
                <li key={c.id}>
                  <button
                    onClick={() => setSelected(c.id)}
                    className={`flex w-full items-center justify-between rounded px-2 py-1.5 text-left text-sm ${
                      selected === c.id ? "bg-ink-700" : "hover:bg-ink-800"
                    }`}
                  >
                    <span className="truncate">{c.name}</span>
                    <Badge tone={c.status === "draft" ? "warn" : "good"}>{c.status}</Badge>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>
        {current ? <MirrorPanel key={current.id} campaign={current} onChange={changed} /> : <Empty>Select a campaign.</Empty>}
      </div>
      <LedgerCard
        engagementId={engagement.id}
        techniques={coverage?.cells.filter((c) => c.exercised > 0).map((c) => c.technique) ?? []}
        refreshKey={tick}
        onRecorded={changed}
      />
      <Trainer engagementId={engagement.id} onScored={changed} />
      <CallbackDrill engagementId={engagement.id} onScored={changed} />
      <AuditLog engagementId={engagement.id} refreshKey={tick} limit={6} moduleFilter="bianca" />
    </div>
  );
}
