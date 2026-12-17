// The Test Fire: run Jackal's identity detections on the client's own exported Entra logs.
// Answers the two questions the synthetic demo cannot: "would this catch anything in our
// tenant?" and "are we even collecting the logs it needs?". Raw logs are not stored.

import { useEffect, useState } from "react";
import {
  api,
  type DriftReport,
  type Readiness,
  type TestFireDetection,
  type TestFireResponse,
  type TestFireRun,
  type TestFireSample,
} from "../api/client";
import { Badge, Button, Card, Empty, ErrorNote, Field, fmtTime, inputCls, short } from "./ui";

const READY_TONE: Record<Readiness, "good" | "warn" | "bad"> = {
  ready: "good",
  degraded: "warn",
  blind: "bad",
};

async function readFiles(files: FileList): Promise<string> {
  const texts = await Promise.all(Array.from(files).map((f) => f.text()));
  if (texts.length === 1) return texts[0];
  // Several exports in one run: JSON stays parsed, CSV / NDJSON go as text.
  const exports = texts.map((t) => {
    try {
      return JSON.parse(t);
    } catch {
      return t;
    }
  });
  return JSON.stringify({ exports });
}

function DetectionRow({ d }: { d: TestFireDetection }) {
  const [open, setOpen] = useState(false);
  return (
    <li className="rounded border border-ink-800">
      <button
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center gap-3 px-3 py-2 text-left hover:bg-ink-800"
      >
        <Badge tone={READY_TONE[d.readiness]}>{d.readiness}</Badge>
        <span className="min-w-0 flex-1 truncate text-sm text-paper-100">{d.name}</span>
        <span className="shrink-0 font-mono text-[11px] text-paper-500">{d.attack_ids.join(" ")}</span>
        {d.sigma_agrees !== null && (
          <span
            title="The exported Sigma rule, run on the same events"
            className={`shrink-0 font-mono text-[10px] ${d.sigma_agrees ? "text-emerald-400" : "text-amber-300"}`}
          >
            {d.sigma_agrees ? "sigma ✓" : `sigma ≠ (${d.sigma_rows})`}
          </span>
        )}
        {d.fired_rows > 0 ? (
          <Badge tone="red">
            fired {d.fired_rows} · {d.users.length} users
            {d.false_positives_per_day !== null ? ` · ${d.false_positives_per_day} FP/day` : ""}
          </Badge>
        ) : (
          <Badge>quiet</Badge>
        )}
      </button>
      {open && (
        <div className="space-y-2 border-t border-ink-800 px-3 py-2 text-[12px] text-paper-300">
          {d.missing.map((m) => (
            <p key={m} className="text-red-300">
              Missing: {m}
            </p>
          ))}
          {d.partial.map((m) => (
            <p key={m} className="text-amber-300">
              Partial: {m}
            </p>
          ))}
          {d.suppressed_rows > 0 && <p>{d.suppressed_rows} rows suppressed by trusted networks.</p>}
          {d.evidence.length > 0 && (
            <table className="w-full font-mono text-[11px]">
              <tbody>
                {d.evidence.map((e) => (
                  <tr key={e.key} className="border-t border-ink-800">
                    <td className="py-1 pr-2 text-paper-500">{fmtTime(e.time)}</td>
                    <td className="pr-2">{e.user ?? "-"}</td>
                    <td className="pr-2">{e.ip ?? "-"}</td>
                    <td className="text-paper-400">{e.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {d.fired_rows > 0 && d.response && <p className="text-paper-400">Response: {d.response}</p>}
        </div>
      )}
    </li>
  );
}

export default function TestFire({ engagementId, onRun }: { engagementId: number; onRun?: () => void }) {
  const [files, setFiles] = useState<FileList | null>(null);
  const [baseline, setBaseline] = useState(false);
  const [sprayUsers, setSprayUsers] = useState(5);
  const [fatiguePrompts, setFatiguePrompts] = useState(5);
  const [asns, setAsns] = useState("");
  const [trusted, setTrusted] = useState("");
  const [result, setResult] = useState<TestFireResponse | null>(null);
  const [runs, setRuns] = useState<TestFireRun[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [recorded, setRecorded] = useState<number | null>(null);
  const [drift, setDrift] = useState<DriftReport | null>(null);

  useEffect(() => {
    api.testFireRuns(engagementId).then(setRuns).catch(() => undefined);
    api.testFireDrift(engagementId).then(setDrift).catch(() => undefined);
  }, [engagementId, result]);

  const done = (r: TestFireResponse) => {
    setResult(r);
    setRecorded(null);
    onRun?.();
  };

  const toLedger = async () => {
    if (!result) return;
    setBusy(true);
    setError(null);
    try {
      const entries = await api.testFireToLedger(engagementId, result.run.id);
      setRecorded(entries.length);
      onRun?.();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  const fire = async () => {
    if (!files || files.length === 0) return;
    setBusy(true);
    setError(null);
    try {
      const body = await readFiles(files);
      done(
        await api.testFire(engagementId, body, {
          baseline,
          label: Array.from(files)
            .map((f) => f.name)
            .join(", ")
            .slice(0, 120),
          spray_users: sprayUsers,
          fatigue_prompts: fatiguePrompts,
          hosting_asns: asns,
          trusted_networks: trusted,
        }),
      );
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  const sample = async (name: TestFireSample) => {
    setBusy(true);
    setError(null);
    try {
      done(await api.testFireSample(engagementId, name));
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  const report = result?.report;
  return (
    <Card
      title="The Test Fire — your real logs"
      subtitle="Run every identity detection on your own exported identity logs: Entra (Graph JSON, Log Analytics / Sentinel JSON or CSV, the sign-in CSV download), the Okta System Log, or Google Workspace Reports. Find out what fires, and which detections are blind because a log isn't collected. Raw logs are processed in memory and never stored."
    >
      <div className="grid gap-3 md:grid-cols-3">
        <Field label="Exports (one or more files)">
          <input
            type="file"
            multiple
            accept=".json,.csv,.ndjson,.jsonl,.txt"
            onChange={(e) => setFiles(e.target.files)}
            className="text-xs text-paper-300"
          />
        </Field>
        <Field label="Spray: distinct users per IP">
          <input
            type="number"
            min={2}
            value={sprayUsers}
            onChange={(e) => setSprayUsers(Number(e.target.value))}
            className={inputCls}
          />
        </Field>
        <Field label="MFA fatigue: denied prompts">
          <input
            type="number"
            min={2}
            value={fatiguePrompts}
            onChange={(e) => setFatiguePrompts(Number(e.target.value))}
            className={inputCls}
          />
        </Field>
        <Field label="Hosting-ASN watchlist (comma-separated)">
          <input value={asns} onChange={(e) => setAsns(e.target.value)} placeholder="14061, 16509" className={inputCls} />
        </Field>
        <Field label="Trusted networks to suppress (CIDR)">
          <input
            value={trusted}
            onChange={(e) => setTrusted(e.target.value)}
            placeholder="10.0.0.0/8, 192.0.2.10/32"
            className={inputCls}
          />
        </Field>
        <label className="flex items-center gap-2 self-end pb-2 text-sm text-paper-300">
          <input type="checkbox" checked={baseline} onChange={(e) => setBaseline(e.target.checked)} />
          Known-clean window (every fire is a false positive)
        </label>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button onClick={fire} disabled={busy || !files || files.length === 0}>
          {busy ? "Firing…" : "Test fire"}
        </Button>
        <span className="text-xs text-paper-500">or try a sample export of the fictional tenant:</span>
        <Button variant="ghost" onClick={() => sample("graph-full")} disabled={busy}>
          Full Graph export
        </Button>
        <Button variant="ghost" onClick={() => sample("portal-signins-only")} disabled={busy}>
          Sign-in CSV only
        </Button>
        <Button variant="ghost" onClick={() => sample("okta")} disabled={busy}>
          Okta System Log
        </Button>
        <Button variant="ghost" onClick={() => sample("google-workspace")} disabled={busy}>
          Google Workspace
        </Button>
      </div>
      {error ? <ErrorNote error={error} /> : null}
      {report && (
        <div className="mt-4 space-y-3">
          <div className="flex flex-wrap items-center gap-2 text-sm text-paper-300">
            <Badge tone="good">{report.summary.ready} ready</Badge>
            <Badge tone="warn">{report.summary.degraded} degraded</Badge>
            <Badge tone="bad">{report.summary.blind} blind</Badge>
            <Badge tone="red">{report.summary.firing} firing</Badge>
            <span className="text-xs text-paper-500">
              {report.events} events · {report.formats.join(", ")} · sha256 {short(report.input_sha256, 12)}
              {report.skipped_rows ? ` · ${report.skipped_rows} rows skipped` : ""}
            </span>
          </div>
          <p className="text-xs text-paper-500">
            {report.tables.map((t) => `${t.table}: ${t.rows}`).join(" · ")}
          </p>
          {!report.baseline && (
            <div className="flex items-center gap-2">
              <Button variant="ghost" onClick={toLedger} disabled={busy || recorded !== null}>
                Record as evidence in the Ledger
              </Button>
              <span className="text-xs text-paper-500">
                {recorded === null
                  ? "Fired → logged, all-blind → missed, per ATT&CK technique. Upgrade to alerted if your SIEM raised it."
                  : `${recorded} outcome(s) recorded.`}
              </span>
            </div>
          )}
          <ul className="space-y-1.5">
            {report.detections.map((d) => (
              <DetectionRow key={d.id} d={d} />
            ))}
          </ul>
        </div>
      )}
      {drift && drift.status !== "no_runs" && <DriftPanel drift={drift} />}
      <div className="mt-4">
        <h3 className="mb-1 text-xs uppercase tracking-wider text-paper-500">Kept runs (summaries only)</h3>
        {runs.length === 0 ? (
          <Empty>No runs yet.</Empty>
        ) : (
          <ul className="space-y-1 text-xs text-paper-400">
            {runs
              .slice()
              .reverse()
              .map((r) => (
                <li key={r.id} className="font-mono">
                  #{r.id} {fmtTime(r.created_at)} · {r.label || "upload"} · {r.events} events · ready{" "}
                  {r.summary.ready} / blind {r.summary.blind} / firing {r.summary.firing}
                  {r.baseline ? " · baseline" : ""}
                </li>
              ))}
          </ul>
        )}
      </div>
    </Card>
  );
}

const DRIFT_TONE: Record<DriftReport["status"], "good" | "bad" | "warn" | "neutral"> = {
  no_runs: "neutral",
  first_run: "neutral",
  no_comparable_run: "neutral",
  regressed: "bad",
  stable: "good",
  improved: "good",
};

const DOT: Record<string, string> = {
  ready: "bg-emerald-500",
  degraded: "bg-amber-500",
  blind: "bg-red-500",
};

/** What changed since the previous run of the same export type, and each detection's history. */
function DriftPanel({ drift }: { drift: DriftReport }) {
  const shown = drift.changes.filter((c) => c.kind !== "added");
  return (
    <div className="mt-4" data-testid="drift">
      <h3 className="mb-1 flex items-center gap-2 text-xs uppercase tracking-wider text-paper-500">
        Readiness drift <Badge tone={DRIFT_TONE[drift.status]}>{drift.status.replace(/_/g, " ")}</Badge>
      </h3>
      <p className="text-sm text-paper-300">{drift.summary}</p>
      {shown.length > 0 && (
        <ul className="mt-2 space-y-1 text-sm">
          {shown.map((c) => (
            <li key={`${c.detection_id}-${c.kind}`} className="flex gap-2">
              <Badge tone={c.severity === "high" ? "bad" : c.severity === "medium" ? "warn" : "neutral"}>
                {c.kind}
              </Badge>
              <span className="text-paper-200">{c.message}</span>
            </li>
          ))}
        </ul>
      )}
      {drift.timeline.length > 0 && drift.timeline[0].points.length > 1 && (
        <table className="mt-3 text-xs">
          <tbody>
            {drift.timeline.map((t) => (
              <tr key={t.detection_id}>
                <td className="pr-3 text-paper-400">{t.name}</td>
                {t.points.map((p) => (
                  <td key={p.run_id} className="px-0.5" title={`run #${p.run_id}: ${p.readiness ?? "not evaluated"}`}>
                    <span
                      className={`inline-block h-2.5 w-2.5 rounded-sm ${p.readiness ? DOT[p.readiness] : "bg-ink-700"}`}
                    />
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
