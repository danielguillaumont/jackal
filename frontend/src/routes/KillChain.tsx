// Step 5 — The Modern Kill Chain: identity attack chains (AiTM, device code, consent) run in
// EMULATED mode only. Each stage shows its ATT&CK ID and emulated action; underneath, the blue
// side: the identity detection that catches it, its Entra ID Protection risk names and KQL.
// Emulated stages only append synthetic events to a local log store — no proxy, token, tenant.

import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import {
  api,
  type AttackChain,
  type ChainRun,
  type ChainStage,
  type IdentityDetection,
  type SyntheticLogEvent,
  type Target,
} from "../api/client";
import AuditLog from "../components/AuditLog";
import DrillCard from "../components/DrillCard";
import { Badge, Button, Card, Empty, ErrorNote, fmtTime } from "../components/ui";
import { useSession } from "../session";
import QueryTabs from "../components/QueryTabs";

function DetectionCard({ d, fired }: { d: IdentityDetection; fired: boolean | null }) {
  if (!d.resolved) {
    return (
      <div className="rounded border border-dashed border-ink-600 p-2 text-xs text-paper-500">
        <span className="font-mono">{d.id}</span> — cited by the chain but not defined in the identity
        detection set.
      </div>
    );
  }
  return (
    <div
      className={`rounded border p-2 text-xs ${
        fired ? "border-sky-500/70 bg-blue-team/15" : "border-ink-700 bg-ink-950"
      }`}
    >
      <div className="flex items-start justify-between gap-2">
        <span className="font-medium text-paper-100">{d.name}</span>
        {fired === true && <Badge tone="blue">fired</Badge>}
        {fired === false && <Badge>quiet</Badge>}
      </div>
      <div className="mt-1 flex flex-wrap gap-1">
        {d.entra_id_protection_risk.map((r) => (
          <span key={r} className="rounded bg-ink-800 px-1.5 py-0.5 font-mono text-[10px] text-sky-300">
            {r}
          </span>
        ))}
      </div>
      <details className="mt-1.5">
        <summary className="cursor-pointer text-paper-500">KQL · {d.data_source.split(" — ")[1] ?? d.data_source}</summary>
        <pre className="mt-1 max-h-48 overflow-auto rounded bg-ink-950 p-2 font-mono text-[10px] leading-relaxed text-sky-200">
          {d.kql}
        </pre>
        {d.sigma_yaml && <QueryTabs sigma={d.sigma_yaml} translations={d.translations} size="text-[10px]" />}
      </details>
    </div>
  );
}

function StageColumn({ stage, run }: { stage: ChainStage; run: ChainRun | null }) {
  const result = run?.stages.find((s) => s.order === stage.order) ?? null;
  const caught = new Set(result?.caught_by ?? []);
  return (
    <div className="flex w-72 shrink-0 flex-col overflow-hidden rounded-lg border border-ink-700 bg-ink-900">
      <div className="space-y-2 border-b border-ink-700 p-3">
        <div className="flex items-center gap-2">
          <span className="font-display text-lg text-brass-400">{stage.order}</span>
          <Badge tone="red">{stage.attack_id}</Badge>
          {stage.emulated ? <Badge tone="warn">emulated</Badge> : <Badge>benign step</Badge>}
        </div>
        <div className="text-sm font-medium text-paper-100">{stage.name}</div>
        <p className="text-xs leading-relaxed text-paper-300">{stage.action}</p>
        {result && (
          <p className="font-mono text-[10px] text-paper-500">
            {result.executed ? `${result.events.length} synthetic event(s) appended` : "not run by the chain engine"}
          </p>
        )}
      </div>
      <div className="flex-1 space-y-2 bg-ink-950/40 p-3">
        <div className="flex items-center gap-2">
          <Badge tone="blue">Blue</Badge>
          {run && stage.emulated && (
            <span className={`text-xs ${caught.size ? "text-sky-300" : "text-red-300"}`}>
              {caught.size ? "caught" : "not detected"}
            </span>
          )}
        </div>
        {stage.detections.length === 0 ? (
          <p className="text-xs text-paper-500">No identity detection mapped (see Bianca for the mail/proxy mirror).</p>
        ) : (
          stage.detections.map((d) => (
            <DetectionCard key={d.id} d={d} fired={run && stage.emulated ? caught.has(d.id) : null} />
          ))
        )}
      </div>
    </div>
  );
}

function who(e: SyntheticLogEvent): string {
  const ev = e.event as Record<string, any>;
  return ev.UserPrincipalName ?? ev.InitiatedBy?.user?.userPrincipalName ?? "—";
}

function LogStore({ events }: { events: SyntheticLogEvent[] }) {
  return (
    <Card
      title="Synthetic log store"
      subtitle="Fictional Entra ID / M365 events (documentation IPs, placeholder ASNs), replayed verbatim from the fixture — their fictional users are fixed; the commissioned target is recorded on the run. The baseline is benign; emulated stages append the rest."
    >
      {events.length === 0 ? (
        <Empty>Empty until the first emulated run loads the baseline.</Empty>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-xs [&_td]:pr-4 [&_th]:pr-4">
            <thead className="text-left text-[10px] uppercase tracking-wider text-paper-500">
              <tr>
                <th className="py-1">#</th>
                <th>Table</th>
                <th>Time</th>
                <th>User</th>
                <th>Detail</th>
                <th>Source</th>
                <th>Fired</th>
              </tr>
            </thead>
            <tbody className="font-mono text-paper-300">
              {events.map((e) => {
                const ev = e.event as Record<string, any>;
                const detail =
                  ev.IPAddress ?? ev.IpAddress
                    ? `${ev.IPAddress ?? ev.IpAddress}${ev.LocationDetails ? ` · ${ev.LocationDetails.countryOrRegion}` : ""}${ev.AuthenticationProtocol ? ` · ${ev.AuthenticationProtocol}` : ""}${ev.RiskEventType ? ` · ${ev.RiskEventType}` : ""}`
                    : (ev.OperationName ?? "");
                return (
                  <tr key={e.id} className="border-t border-ink-800">
                    <td className="py-1">{e.id}</td>
                    <td>{e.log_table}</td>
                    <td className="whitespace-nowrap">{e.time_generated.replace("T", " ").replace("Z", "")}</td>
                    <td>{who(e)}</td>
                    <td>{detail}</td>
                    <td>{e.source === "chain" ? `run #${e.chain_run_id} · stage ${e.stage_order}` : "baseline"}</td>
                    <td className="space-x-1">
                      {e.fired.map((f) => (
                        <Badge key={f} tone="blue">
                          {f.replace("det-", "")}
                        </Badge>
                      ))}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

export default function KillChain() {
  const { engagement, canWrite, commission } = useSession();
  const [chains, setChains] = useState<AttackChain[]>([]);
  const [chainId, setChainId] = useState<string>("chain-aitm");
  const [targets, setTargets] = useState<Target[]>([]);
  const [targetId, setTargetId] = useState<number>(0);
  const [runs, setRuns] = useState<ChainRun[]>([]);
  const [logs, setLogs] = useState<SyntheticLogEvent[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [tick, setTick] = useState(0);
  const [drilling, setDrilling] = useState(false);

  useEffect(() => {
    api.chains().then(setChains).catch(setError);
  }, []);

  const load = useCallback(async () => {
    if (!engagement) return;
    const [t, r, l] = await Promise.all([
      api.targets(engagement.id),
      api.chainRuns(engagement.id),
      api.logStore(engagement.id),
    ]);
    setTargets(t.filter((x) => x.kind === "person"));
    setRuns(r);
    setLogs(l);
  }, [engagement]);

  useEffect(() => {
    load().catch(setError);
  }, [load, tick]);

  useEffect(() => {
    if (!targetId && targets.length) setTargetId(targets[0].id);
  }, [targets, targetId]);

  const chain = useMemo(() => chains.find((c) => c.id === chainId) ?? null, [chains, chainId]);
  const latest = runs.find((r) => r.chain_id === chainId) ?? null;
  const allow = new Set(commission?.allowlist ?? []);

  if (!engagement) return <Empty>Select an engagement first.</Empty>;

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.runChain(chainId, targetId);
      setTick((t) => t + 1);
    } catch (e) {
      setError(e);
      setTick((t) => t + 1);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-3xl text-paper-100">The Modern Kill Chain</h1>
        <p className="mt-1 max-w-3xl text-sm text-paper-300">
          Identity-centric attack chains — AiTM session theft, device-code phishing, OAuth consent phishing — run in{" "}
          <span className="text-amber-300">emulated mode only</span>. No proxy is stood up, no token, cookie or device
          code is obtained, and no tenant is contacted: each emulated stage appends synthetic events to a local log
          store, and the identity detections fire on them. Runs are gated by the Commission and audited.
        </p>
      </div>

      <div className="flex flex-wrap items-end gap-3">
        <div className="flex flex-wrap gap-2">
          {chains.map((c) => (
            <Button key={c.id} variant={c.id === chainId ? "primary" : "ghost"} onClick={() => setChainId(c.id)}>
              {c.name}
            </Button>
          ))}
        </div>
        {canWrite && (
          <div className="ml-auto flex items-center gap-2">
            <select
              className="rounded border border-ink-600 bg-ink-950 px-2 py-1.5 text-sm text-paper-100"
              value={targetId}
              onChange={(e) => setTargetId(Number(e.target.value))}
            >
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                  {allow.has(t.id) ? "" : " (not in scope)"}
                </option>
              ))}
            </select>
            <Button onClick={run} disabled={busy || !targetId}>
              {busy ? "Emulating…" : "Run chain (emulated)"}
            </Button>
          </div>
        )}
      </div>
      <ErrorNote error={error} />

      {chain && (
        <Card
          title={chain.name}
          subtitle={chain.description}
          actions={
            latest && (
              <span className="font-mono text-xs text-paper-500">
                last run #{latest.id} · {latest.target_name} · {fmtTime(latest.created_at)}
              </span>
            )
          }
        >
          <div className="flex items-stretch gap-2 overflow-x-auto pb-2">
            {chain.stages.map((s, i) => (
              <Fragment key={s.order}>
                {i > 0 && <div className="self-center text-xl text-paper-500">→</div>}
                <StageColumn stage={s} run={latest} />
              </Fragment>
            ))}
          </div>
          {!latest && <p className="mt-2 text-xs text-paper-500">Not run yet in this engagement — detections are idle.</p>}
        </Card>
      )}

      <DrillCard run={latest} onChange={() => setTick((t) => t + 1)} onActive={setDrilling} />
      {drilling ? (
        <Card title="Synthetic log store">
          <p className="text-sm text-paper-500">Hidden while a drill is open, so the answers stay hidden too.</p>
        </Card>
      ) : (
        <LogStore events={logs} />
      )}
      <AuditLog engagementId={engagement.id} refreshKey={tick} limit={6} moduleFilter="killchain" />
    </div>
  );
}
