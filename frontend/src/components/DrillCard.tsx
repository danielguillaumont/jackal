// Drill: the SOC's turn. Triage an emulated run's events, mixed with benign baseline, unlabeled.

import { useEffect, useState } from "react";
import { api, type ChainRun, type Drill, type DrillAnswer } from "../api/client";
import { Badge, Button, Card, ErrorNote, inputCls } from "./ui";

const SUMMARY_KEYS = [
  "UserPrincipalName",
  "OperationName",
  "AppDisplayName",
  "IPAddress",
  "IpAddress",
  "AutonomousSystemNumber",
  "RiskLevel",
  "AuthenticationProtocol",
  "ResultType",
  "RiskEventType",
];

function summary(event: Record<string, unknown>): string {
  const parts = SUMMARY_KEYS.filter((k) => event[k] !== undefined && event[k] !== "").map(
    (k) => `${k}=${String(event[k])}`,
  );
  const device = event.DeviceDetail as { deviceId?: string } | undefined;
  if (device && typeof device === "object") parts.push(`deviceId=${device.deviceId || "(none)"}`);
  const by = event.InitiatedBy as { user?: { userPrincipalName?: string } } | undefined;
  if (by?.user?.userPrincipalName) parts.push(`by=${by.user.userPrincipalName}`);
  return parts.join(" · ");
}

const pct = (x: number) => `${Math.round(x * 100)}%`;

export default function DrillCard({
  run,
  onChange,
  onActive,
}: {
  run: ChainRun | null;
  onChange: () => void;
  onActive: (active: boolean) => void;
}) {
  const [drill, setDrill] = useState<Drill | null>(null);
  const [marks, setMarks] = useState<Record<number, DrillAnswer>>({});
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setDrill(null);
    setMarks({});
  }, [run?.id]);

  useEffect(() => {
    onActive(!!drill && !drill.result);
  }, [drill, onActive]);

  const start = async () => {
    if (!run) return;
    setError(null);
    try {
      setDrill(await api.startDrill(run.id));
      setMarks({});
      onChange();
    } catch (e) {
      setError(e);
    }
  };

  const toggle = (id: number) =>
    setMarks((m) => {
      const next = { ...m };
      if (next[id]) delete next[id];
      else next[id] = { event_id: id, verdict: "malicious", technique: null };
      return next;
    });

  const submit = async () => {
    if (!drill) return;
    setBusy(true);
    setError(null);
    try {
      const answers = drill.queue.map(
        (q) => marks[q.id] ?? ({ event_id: q.id, verdict: "benign" } as DrillAnswer),
      );
      setDrill(await api.submitDrill(drill.id, answers));
      onChange();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  const res = drill?.result;
  return (
    <Card
      title="Drill"
      subtitle="The SOC's turn: triage the latest run's events mixed with benign baseline, unlabeled. Mark what is malicious and name the technique if you can. The log store is hidden while a drill is open."
      actions={
        run && (
          <Button variant="ghost" onClick={start}>
            {drill ? "Restart drill" : `Start drill on run #${run.id}`}
          </Button>
        )
      }
    >
      <ErrorNote error={error} />
      {!run && <p className="text-sm text-paper-500">Run this chain first; the drill replays its events.</p>}
      {drill && !res && (
        <div className="space-y-2">
          <ul className="space-y-1 text-xs">
            {drill.queue.map((q) => {
              const m = marks[q.id];
              return (
                <li
                  key={q.id}
                  className={`flex flex-wrap items-center gap-2 rounded border p-2 ${
                    m ? "border-red-700 bg-red-950/30" : "border-ink-700"
                  }`}
                >
                  <input type="checkbox" checked={!!m} onChange={() => toggle(q.id)} aria-label="Malicious" />
                  <span className="font-mono text-paper-500">{q.time_generated.slice(0, 19)}</span>
                  <span className="font-mono text-sky-300">{q.log_table}</span>
                  <span className="min-w-0 flex-1 break-words text-paper-300">{summary(q.event)}</span>
                  {m && (
                    <input
                      className={`${inputCls} w-28 font-mono text-xs`}
                      placeholder="T1557"
                      value={m.technique ?? ""}
                      onChange={(e) =>
                        setMarks((all) => ({
                          ...all,
                          [q.id]: { ...m, technique: e.target.value.trim() || null },
                        }))
                      }
                    />
                  )}
                </li>
              );
            })}
          </ul>
          <Button onClick={submit} disabled={busy}>
            Submit triage ({Object.keys(marks).length} marked malicious)
          </Button>
        </div>
      )}
      {res && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-3">
            <span className="font-display text-3xl text-paper-100">{res.score}</span>
            <span className="text-xs text-paper-500">/ 100</span>
            <Badge tone="blue">recall {pct(res.recall)}</Badge>
            <Badge tone="neutral">precision {pct(res.precision)}</Badge>
            <Badge tone="neutral">technique {pct(res.technique_accuracy)}</Badge>
            <span className="text-xs text-paper-500">
              {res.true_positives} caught · {res.missed} missed · {res.false_positives} false positive(s) ·{" "}
              {res.minutes_taken} min
            </span>
          </div>
          <div className="flex flex-wrap gap-2">
            {res.stages.map((s) => (
              <div
                key={s.order}
                className={`rounded border p-2 text-xs ${s.caught ? "border-sky-500/70" : "border-red-800"}`}
              >
                <div className="text-paper-100">
                  {s.order}. {s.name}
                </div>
                <div className="font-mono text-[10px] text-paper-500">{s.attack_id}</div>
                <Badge tone={s.caught ? "blue" : "bad"}>
                  {s.caught ? (s.technique_named ? "caught + named" : "caught") : "missed"}
                </Badge>
              </div>
            ))}
          </div>
          {res.first_caught_stage !== null && (
            <p className="text-xs text-paper-300">First caught at stage {res.first_caught_stage}. Earlier is better.</p>
          )}
        </div>
      )}
    </Card>
  );
}
