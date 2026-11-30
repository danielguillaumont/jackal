// Step 2 — The Approach: gated, offline OSINT collection into a cited, expiring dossier.

import { useCallback, useEffect, useState } from "react";
import { api, type AttackSurface, type Dossier, type TargetSurface } from "../api/client";
import AuditLog from "../components/AuditLog";
import { Badge, Button, Card, Empty, ErrorNote, fmtTime } from "../components/ui";
import { useSession } from "../session";

function daysLeft(iso: string): string {
  const ms = new Date(iso).getTime() - Date.now();
  if (ms <= 0) return "expired";
  const d = Math.floor(ms / 864e5);
  return d >= 1 ? `${d}d left` : `${Math.ceil(ms / 36e5)}h left`;
}

function scoreTone(score: number): "good" | "warn" | "bad" {
  return score >= 60 ? "bad" : score >= 30 ? "warn" : "good";
}

function ScoreGauge({ dossier }: { dossier: Dossier }) {
  const { score, categories } = dossier.surface;
  return (
    <Card title="Human attack surface" subtitle="Weighted exposure across five categories (0–100).">
      <div className="flex items-baseline gap-3">
        <span className="font-display text-5xl text-paper-100">{score}</span>
        <Badge tone={scoreTone(score)}>{score >= 60 ? "high" : score >= 30 ? "moderate" : "low"}</Badge>
      </div>
      <ul className="mt-4 space-y-2">
        {categories.map((c) => (
          <li key={c.category}>
            <div className="flex justify-between text-xs text-paper-300">
              <span className="capitalize">{c.category}</span>
              <span className="font-mono text-paper-500">
                {c.findings} · {Math.round(c.exposure * 100)}% × {c.weight}
              </span>
            </div>
            <div className="mt-1 h-1.5 rounded bg-ink-700">
              <div className="h-1.5 rounded bg-brass-500" style={{ width: `${c.exposure * 100}%` }} />
            </div>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function AttackSurfaceCard({ targetId, tick }: { targetId: number; tick: number }) {
  const [surface, setSurface] = useState<AttackSurface | null>(null);
  useEffect(() => {
    api.attackSurface(targetId).then(setSurface).catch(() => setSurface(null));
  }, [targetId, tick]);
  if (!surface || surface.hosts.length === 0) return null;
  return (
    <Card
      title="Attack surface"
      subtitle={`${surface.source} — fictional hosts on RFC 5737 documentation IPs; offline enrichment, not a live scan.`}
    >
      <div className="grid gap-3 md:grid-cols-3">
        {surface.hosts.map((h) => (
          <div key={h.ip} className="rounded border border-ink-700 p-3 text-xs">
            <div className="font-mono text-paper-100">{h.hostname}</div>
            <div className="font-mono text-[11px] text-paper-500">{h.ip}</div>
            <ul className="mt-2 space-y-1.5">
              {h.ports.map((p) => (
                <li key={p.port}>
                  <span className="font-mono text-sky-300">
                    {p.port}/{p.service}
                  </span>{" "}
                  <span className="text-paper-300">{p.note}</span>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
      {surface.notes.length > 0 && (
        <ul className="mt-4 space-y-1 text-xs text-paper-300">
          {surface.notes.map((n) => (
            <li key={n.text} className="flex flex-wrap items-center gap-2">
              <span>▸ {n.text}</span>
              {n.detections.map((d) => (
                <Badge key={d} tone="blue">
                  {d}
                </Badge>
              ))}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

export default function Approach() {
  const { engagement, canWrite } = useSession();
  const [summary, setSummary] = useState<TargetSurface[]>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const [dossier, setDossier] = useState<Dossier | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [note, setNote] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [tick, setTick] = useState(0);

  const loadSummary = useCallback(async () => {
    if (!engagement) return;
    const s = await api.engagementDossier(engagement.id);
    setSummary(s);
    setSelected((cur) => cur ?? s.find((t) => t.target_name !== "")?.target_id ?? null);
  }, [engagement]);

  useEffect(() => {
    loadSummary().catch(setError);
  }, [loadSummary, tick]);

  useEffect(() => {
    if (selected) api.dossier(selected).then(setDossier).catch(setError);
  }, [selected, tick]);

  const run = async () => {
    if (!selected) return;
    setBusy(true);
    setError(null);
    setNote(null);
    try {
      const r = await api.collect(selected);
      setNote(`${r.connector}: ${r.items_added} new, ${r.items_refreshed} refreshed.`);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
      setTick((t) => t + 1);
    }
  };

  const sweep = async () => {
    if (!engagement) return;
    try {
      const r = await api.sweep(engagement.id);
      setNote(`Retention sweep purged ${r.purged} expired item(s).`);
    } catch (e) {
      setError(e);
    }
    setTick((t) => t + 1);
  };

  if (!engagement) return <Empty>Select an engagement first.</Empty>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-3xl text-paper-100">The Approach</h1>
        <p className="mt-1 max-w-3xl text-sm text-paper-300">
          Passive reconnaissance. Collection is gated on the <code>osint</code> channel and runs offline
          against fixtures. Every finding carries its source, confidence, citation and a retention clock. For the
          organization, a synthetic Nmap scan enriches the attack surface (exposed services and what they enable).
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-[18rem_1fr]">
        <Card title="Targets">
          <ul className="space-y-1">
            {summary.map((t) => (
              <li key={t.target_id}>
                <button
                  onClick={() => {
                    setSelected(t.target_id);
                    setError(null);
                    setNote(null);
                  }}
                  className={`flex w-full items-center justify-between rounded px-2 py-1.5 text-left text-sm ${
                    selected === t.target_id ? "bg-ink-700" : "hover:bg-ink-800"
                  }`}
                >
                  <span>{t.target_name}</span>
                  <span className="font-mono text-xs text-paper-500">
                    {t.items ? `${t.items} · ${t.score}` : "—"}
                  </span>
                </button>
              </li>
            ))}
          </ul>
          {canWrite && (
            <Button variant="ghost" className="mt-4 w-full" onClick={sweep}>
              Run retention sweep
            </Button>
          )}
        </Card>

        <div className="space-y-6">
          <Card
            title={dossier ? `Dossier — ${dossier.target_name}` : "Dossier"}
            subtitle="Collected via the configured OSINT connector (mock, offline)."
            actions={
              <Button onClick={run} disabled={!canWrite || !selected || busy}>
                {busy ? "Collecting…" : "Run collection"}
              </Button>
            }
          >
            <div className="space-y-3">
              <ErrorNote error={error} />
              {note && <p className="text-sm text-emerald-300">{note}</p>}
              {!dossier || dossier.items.length === 0 ? (
                <Empty>No findings yet. Run a collection.</Empty>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="text-xs uppercase tracking-wider text-paper-500">
                      <tr>
                        <th className="py-2 pr-3">Type</th>
                        <th className="py-2 pr-3">Finding</th>
                        <th className="py-2 pr-3">Source / citation</th>
                        <th className="py-2 pr-3">Confidence</th>
                        <th className="py-2">Retention</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-ink-800">
                      {dossier.items.map((i) => (
                        <tr key={i.id} className="align-top">
                          <td className="py-2 pr-3">
                            <Badge>{i.data_type}</Badge>
                            <div className="mt-1 text-[11px] text-paper-500">{i.category}</div>
                          </td>
                          <td className="py-2 pr-3 text-paper-100">{i.value}</td>
                          <td className="py-2 pr-3">
                            <div className="text-paper-300">{i.source}</div>
                            <div className="font-mono text-[11px] break-all text-paper-500">{i.citation}</div>
                          </td>
                          <td className="py-2 pr-3">
                            <div className="h-1.5 w-20 rounded bg-ink-700">
                              <div className="h-1.5 rounded bg-sky-400" style={{ width: `${i.confidence * 100}%` }} />
                            </div>
                            <span className="font-mono text-[11px] text-paper-500">{i.confidence.toFixed(2)}</span>
                          </td>
                          <td className="py-2 whitespace-nowrap">
                            <div className="text-xs text-paper-300">{daysLeft(i.expires_at)}</div>
                            <div className="text-[11px] text-paper-500">{fmtTime(i.expires_at)}</div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </Card>
          {dossier && dossier.items.length > 0 && <ScoreGauge dossier={dossier} />}
          {selected && <AttackSurfaceCard targetId={selected} tick={tick} />}
        </div>
      </div>
      <AuditLog engagementId={engagement.id} refreshKey={tick} limit={8} />
    </div>
  );
}
