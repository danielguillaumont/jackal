// Step 4 — Norman: assemble a campaign, launch a benign simulation, step a vishing practice script.

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  api,
  type Campaign,
  type Detectability,
  type Channel,
  type IocPanel,
  type Persona,
  type Pretext,
  type RenderedPretext,
  type SimEventType,
  type SimStats,
  type Target,
  type VishingStep,
} from "../api/client";
import AuditLog from "../components/AuditLog";
import Courier from "../components/Courier";
import { Badge, Button, Card, Empty, ErrorNote, Field, inputCls } from "../components/ui";
import { useSession } from "../session";

const SIM_CHANNELS: Channel[] = ["email", "sms", "voice"];
const NEXT_STAGES: SimEventType[] = ["opened", "clicked", "reported", "trained"];

function Workshop({
  eid,
  targets,
  personas,
  pretexts,
  onDone,
}: {
  eid: number;
  targets: Target[];
  personas: Persona[];
  pretexts: Pretext[];
  onDone: (c: Campaign) => void;
}) {
  const { commission } = useSession();
  const [name, setName] = useState("Q1 supplier onboarding sim");
  const [channel, setChannel] = useState<Channel>("email");
  const [pretextId, setPretextId] = useState<number>(0);
  const [personaId, setPersonaId] = useState<number | null>(null);
  const [recipients, setRecipients] = useState<number[]>([]);
  const [error, setError] = useState<unknown>(null);

  const forChannel = pretexts.filter((p) => p.channel === channel);
  useEffect(() => {
    setPretextId(forChannel[0]?.id ?? 0);
  }, [channel, pretexts.length]);

  const active = personas.filter((p) => p.status === "active");
  const allow = new Set(commission?.allowlist ?? []);
  const people = targets.filter((t) => t.kind === "person");
  const toggle = (id: number) =>
    setRecipients((r) => (r.includes(id) ? r.filter((x) => x !== id) : [...r, id]));

  const submit = async () => {
    setError(null);
    try {
      const c = await api.assembleCampaign(eid, {
        name,
        channel,
        pretext_id: pretextId,
        persona_id: personaId,
        recipient_target_ids: recipients,
      });
      onDone(c);
    } catch (e) {
      setError(e);
    }
  };

  const pretext = pretexts.find((p) => p.id === pretextId);
  return (
    <Card title="Workshop" subtitle="Channel + pretext (ATT&CK-mapped) + persona + recipients.">
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="space-y-3">
          <Field label="Campaign name">
            <input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label="Channel">
            <div className="flex gap-3">
              {SIM_CHANNELS.map((ch) => (
                <label key={ch} className="flex items-center gap-1.5 text-sm">
                  <input type="radio" checked={channel === ch} onChange={() => setChannel(ch)} />
                  {ch}
                </label>
              ))}
            </div>
          </Field>
          <Field label="Pretext template">
            <select className={inputCls} value={pretextId} onChange={(e) => setPretextId(Number(e.target.value))}>
              {forChannel.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.title}
                </option>
              ))}
            </select>
          </Field>
          {pretext && (
            <div className="flex flex-wrap gap-1.5">
              {pretext.mitre_mapping.map((t) => (
                <Badge key={t} tone="red">
                  {t}
                </Badge>
              ))}
            </div>
          )}
          <Field label="Persona (active legends only)">
            <select
              className={inputCls}
              value={personaId ?? ""}
              onChange={(e) => setPersonaId(e.target.value ? Number(e.target.value) : null)}
            >
              <option value="">— none —</option>
              {active.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} · {p.cover_org}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <div className="space-y-3">
          <Field label="Recipients">
            <div className="space-y-1 rounded border border-ink-700 p-2">
              {people.map((t) => (
                <label key={t.id} className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={recipients.includes(t.id)} onChange={() => toggle(t.id)} />
                  <span className={allow.has(t.id) ? "" : "text-paper-500"}>{t.name}</span>
                  {!allow.has(t.id) && <Badge tone="bad">not in scope</Badge>}
                </label>
              ))}
            </div>
          </Field>
          <p className="text-xs text-paper-500">
            Out-of-scope recipients can be added to a draft, but the Commission gate will refuse the launch.
          </p>
          <ErrorNote error={error} />
          <Button onClick={submit} disabled={!name || !pretextId}>
            Assemble campaign
          </Button>
        </div>
      </div>
    </Card>
  );
}

function VishingStepper({ campaign }: { campaign: Campaign }) {
  const [step, setStep] = useState<VishingStep | null>(null);
  const [trail, setTrail] = useState<string[]>([]);
  const [error, setError] = useState<unknown>(null);

  const go = useCallback(
    (node?: string) => {
      api
        .vishingStep(campaign.id, node)
        .then((s) => {
          setStep(s);
          setTrail((t) => (node ? [...t, s.node_id] : [s.node_id]));
        })
        .catch(setError);
    },
    [campaign.id],
  );

  useEffect(() => go(), [go]);

  return (
    <Card
      title="Vishing practice script"
      subtitle="Stepped through for training. No call is placed and no audio is produced."
      actions={<Button variant="ghost" onClick={() => go()}>Restart</Button>}
    >
      <ErrorNote error={error} />
      {step && (
        <div className="space-y-3">
          <div className="font-mono text-[11px] text-paper-500">{trail.join(" → ")}</div>
          <div className="rounded border border-ink-700 bg-ink-950 p-3">
            <Badge tone={step.node.speaker === "operator" ? "red" : step.node.speaker === "recipient" ? "blue" : "neutral"}>
              {step.node.speaker}
            </Badge>
            <p className="mt-2 text-paper-100">{step.node.line}</p>
            {step.node.coaching && <p className="mt-2 text-xs text-brass-400">Coaching: {step.node.coaching}</p>}
          </div>
          {step.is_terminal ? (
            <Badge tone={step.node.terminal === "pass" ? "good" : "warn"}>outcome: {step.node.terminal}</Badge>
          ) : (
            <div className="flex flex-wrap gap-2">
              {step.node.options.map((o) => (
                <Button key={o.next} variant="ghost" onClick={() => go(o.next)}>
                  {o.label}
                </Button>
              ))}
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

function DetectabilityCard({ campaign }: { campaign: Campaign }) {
  const [assume, setAssume] = useState<string[]>([]);
  const [d, setD] = useState<Detectability | null>(null);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => setAssume([]), [campaign.id]);
  useEffect(() => {
    api.detectability(campaign.id, assume).then(setD).catch(setError);
  }, [campaign, assume]);
  if (!d) return <ErrorNote error={error} />;
  const tone = d.score >= 67 ? "bg-sky-400" : d.score >= 34 ? "bg-amber-400" : "bg-red-400";
  const toggle = (id: string) =>
    setAssume((a) => (a.includes(id) ? a.filter((x) => x !== id) : [...a, id]));
  return (
    <Card
      title="Detectability (OPSEC)"
      subtitle="How likely this simulation is to be caught, and by which Bianca detection. Blue-aware — no evasion is built."
    >
      <div className="grid gap-6 lg:grid-cols-[14rem_1fr]">
        <div>
          <div className="font-display text-5xl text-paper-100">{d.score}</div>
          <div className="mt-2 h-2 w-full rounded bg-ink-700">
            <div className={`h-2 rounded ${tone}`} style={{ width: `${d.score}%` }} />
          </div>
          <p className="mt-2 text-xs text-paper-300">{d.band}</p>
          <h3 className="mt-4 text-xs uppercase tracking-wider text-paper-500">Would likely fire</h3>
          <ul className="mt-1 space-y-1.5 text-xs">
            {d.detections.length === 0 && <li className="text-paper-500">Nothing — out-of-band or uncovered.</li>}
            {d.detections.map((x) => (
              <li key={x.id}>
                <Badge tone={x.resolved ? "blue" : "neutral"}>{x.id}</Badge>
                {!x.resolved && <span className="ml-1 text-[10px] text-paper-500">not defined yet</span>}
                <div className="mt-0.5 text-paper-500">because: {x.because.join("; ")}</div>
              </li>
            ))}
          </ul>
        </div>
        <table className="w-full text-xs">
          <thead className="text-left text-[10px] uppercase tracking-wider text-paper-500">
            <tr>
              <th className="py-1 pr-3">Factor</th>
              <th className="pr-3">Weight</th>
              <th className="pr-3">Basis</th>
              <th>What-if</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-ink-800">
            {d.factors.map((f) => (
              <tr key={f.id} className={f.present ? "text-paper-100" : "text-paper-500"}>
                <td className="py-1.5 pr-3">
                  {f.label}
                  <div className="text-[11px] text-paper-500">{f.present ? f.why : f.note}</div>
                </td>
                <td className="pr-3 font-mono">{f.weight}</td>
                <td className="pr-3">
                  <Badge tone={f.basis === "derived" ? "good" : f.basis === "assumed" ? "warn" : "neutral"}>
                    {f.basis}
                  </Badge>
                </td>
                <td>
                  {f.basis !== "derived" && (
                    <input
                      type="checkbox"
                      aria-label={`assume ${f.label}`}
                      checked={assume.includes(f.id)}
                      onChange={() => toggle(f.id)}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function CampaignPanel({
  campaign,
  targets,
  onChange,
}: {
  campaign: Campaign;
  targets: Target[];
  onChange: () => void;
}) {
  const { canWrite } = useSession();
  const [stats, setStats] = useState<SimStats | null>(null);
  const [preview, setPreview] = useState<RenderedPretext | null>(null);
  const [iocs, setIocs] = useState<IocPanel | null>(null);
  const [error, setError] = useState<unknown>(null);
  const names = new Map(targets.map((t) => [t.id, t.name]));

  useEffect(() => {
    setError(null);
    api.campaignStats(campaign.id).then(setStats).catch(() => undefined);
    api.campaignIocs(campaign.id).then(setIocs).catch(() => undefined);
    if (campaign.channel !== "voice")
      api.previewCampaign(campaign.id).then(setPreview).catch(() => setPreview(null));
    else setPreview(null);
  }, [campaign]);

  const act = async (fn: () => Promise<unknown>) => {
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(e);
    }
    onChange();
  };

  const counters: [string, number | undefined][] = [
    ["sent", stats?.sent],
    ["opened", stats?.opened],
    ["clicked", stats?.clicked],
    ["reported", stats?.reported],
    ["trained", stats?.trained],
  ];

  return (
    <div className="space-y-6">
      <Card
        title={campaign.name}
        subtitle={`${campaign.channel} · ${campaign.recipients.length} recipient(s)`}
        actions={
          <>
            <Badge tone={campaign.status === "active" ? "good" : "warn"}>{campaign.status}</Badge>
            {canWrite && campaign.status === "draft" && campaign.recipients.length > 0 && (
              <Button onClick={() => act(() => api.launchCampaign(campaign.id))}>Launch simulation</Button>
            )}
          </>
        }
      >
        <ErrorNote error={error} />
        <div className="grid grid-cols-5 gap-3">
          {counters.map(([label, n]) => (
            <div key={label} className="rounded border border-ink-700 bg-ink-950 p-3 text-center">
              <div className="font-display text-3xl text-paper-100">{n ?? 0}</div>
              <div className="text-[11px] uppercase tracking-wider text-paper-500">{label}</div>
            </div>
          ))}
        </div>
        {stats && stats.sent > 0 && (
          <p className="mt-3 text-sm text-paper-300">
            Click rate <span className="text-red-300">{Math.round(stats.click_rate * 100)}%</span> · report rate{" "}
            <span className="text-sky-300">{Math.round(stats.report_rate * 100)}%</span>
          </p>
        )}

        {campaign.recipients.length > 0 && (
          <table className="mt-4 w-full text-left text-sm">
            <thead className="text-xs uppercase tracking-wider text-paper-500">
              <tr>
                <th className="py-2 pr-3">Recipient</th>
                <th className="py-2 pr-3">Stages reached</th>
                <th className="py-2">Simulate behaviour</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-ink-800">
              {campaign.recipients.map((r) => (
                <tr key={r.recipient_ref}>
                  <td className="py-2 pr-3">{(r.target_id && names.get(r.target_id)) || r.recipient_ref}</td>
                  <td className="py-2 pr-3">
                    <div className="flex flex-wrap gap-1">
                      {r.stages.map((s) => (
                        <Badge key={s} tone={s === "reported" ? "blue" : s === "clicked" ? "red" : "neutral"}>
                          {s}
                        </Badge>
                      ))}
                    </div>
                  </td>
                  <td className="py-2">
                    {campaign.status === "active" && canWrite && (
                      <div className="flex flex-wrap gap-1">
                        {NEXT_STAGES.filter((s) => !r.stages.includes(s)).map((s) => (
                          <button
                            key={s}
                            className="rounded border border-ink-600 px-2 py-0.5 text-xs hover:bg-ink-800"
                            onClick={() => act(() => api.advance(campaign.id, r.recipient_ref, s))}
                          >
                            {s}
                          </button>
                        ))}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      {preview && (
        <div className="grid gap-6 xl:grid-cols-2">
          <Card title="Rendered pretext" subtitle={preview.subject}>
            <pre className="whitespace-pre-wrap font-sans text-sm text-paper-300">{preview.body}</pre>
          </Card>
          <Card
            title="Where the click lands"
            subtitle="A static training page — no form, no inputs, no capture endpoint."
            actions={<Badge tone="good">collects nothing</Badge>}
          >
            <iframe
              title="Training page preview"
              sandbox=""
              src={preview.training_url}
              className="h-72 w-full rounded border border-ink-700 bg-ink-950"
            />
          </Card>
        </div>
      )}

      {campaign.has_vishing_script && <VishingStepper campaign={campaign} />}

      {canWrite && <Courier campaign={campaign} onImported={onChange} />}

      <DetectabilityCard campaign={campaign} />

      {iocs && (
        <Card title="Your own IOCs" subtitle="What this campaign would leave behind — the handoff to Bianca.">
          <div className="grid gap-6 lg:grid-cols-2 text-sm">
            <ul className="space-y-1.5">
              {iocs.iocs.map((i, n) => (
                <li key={n}>
                  <Badge>{i.type}</Badge> <span className="font-mono text-xs text-paper-100">{i.value}</span>
                  <div className="text-xs text-paper-500">{i.note}</div>
                </li>
              ))}
            </ul>
            <div>
              <h3 className="text-xs uppercase tracking-wider text-paper-500">Expected telemetry</h3>
              <ul className="mt-1 list-disc space-y-1 pl-5 text-paper-300">
                {iocs.telemetry_hints.map((t) => (
                  <li key={t}>{t}</li>
                ))}
              </ul>
            </div>
          </div>
        </Card>
      )}
    </div>
  );
}

export default function Norman() {
  const { engagement, canWrite } = useSession();
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [personas, setPersonas] = useState<Persona[]>([]);
  const [pretexts, setPretexts] = useState<Pretext[]>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const [tick, setTick] = useState(0);

  const load = useCallback(async () => {
    if (!engagement) return;
    const [c, t, p, pt] = await Promise.all([
      api.campaigns(engagement.id),
      api.targets(engagement.id),
      api.personas(engagement.id),
      api.pretexts(),
    ]);
    setCampaigns(c);
    setTargets(t.filter((x) => x.kind !== "ai_agent"));
    setPersonas(p);
    setPretexts(pt);
  }, [engagement]);

  useEffect(() => {
    load().catch(() => undefined);
  }, [load, tick]);

  const current = useMemo(() => campaigns.find((c) => c.id === selected) ?? null, [campaigns, selected]);
  const changed = () => setTick((t) => t + 1);

  if (!engagement) return <Empty>Select an engagement first.</Empty>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-3xl text-paper-100">Norman</h1>
        <p className="mt-1 max-w-3xl text-sm text-paper-300">
          Assemble a campaign from parts and run it as a <span className="text-brass-400">benign simulation</span>.
          Only engagement events are recorded; every link lands on a static training page. Launch is gated
          per recipient by the Commission.
        </p>
      </div>
      {canWrite && (
        <Workshop
          eid={engagement.id}
          targets={targets}
          personas={personas}
          pretexts={pretexts}
          onDone={(c) => {
            setSelected(c.id);
            changed();
          }}
        />
      )}
      <div className="grid gap-6 lg:grid-cols-[16rem_1fr]">
        <Card title="Campaigns">
          {campaigns.length === 0 ? (
            <Empty>No campaigns yet.</Empty>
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
                    <Badge tone={c.status === "active" ? "good" : "warn"}>{c.channel}</Badge>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>
        {current ? (
          <CampaignPanel campaign={current} targets={targets} onChange={changed} />
        ) : (
          <Empty>Select or assemble a campaign.</Empty>
        )}
      </div>
      <AuditLog engagementId={engagement.id} refreshKey={tick} limit={8} />
    </div>
  );
}
