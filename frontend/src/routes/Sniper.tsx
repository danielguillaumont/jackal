// Step 3 — The Sniper: single-target precision mode over the existing modules. One fictional,
// commissioned subject: the Approach dossier, simulation events, emulated chain runs and gate
// refusals fused into a timeline, then a benign multi-channel plan from the built-in pretexts.
// It plans; it never sends. Gated on `osint`, refused unless the subject is provably fictional.

import { useCallback, useEffect, useState } from "react";
import { api, type AssistDraft, type SniperPlan, type Target } from "../api/client";
import AuditLog from "../components/AuditLog";
import { Badge, Button, Card, Empty, ErrorNote, fmtTime, short } from "../components/ui";
import { useSession } from "../session";

const KIND_TONE: Record<string, "blue" | "brass" | "red" | "bad"> = {
  osint: "blue",
  campaign: "brass",
  chain: "red",
  refusal: "bad",
};

function Timeline({ plan }: { plan: SniperPlan }) {
  if (plan.timeline.length === 0) return <Empty>Nothing recorded yet — run a collection in the Approach.</Empty>;
  return (
    <ol className="relative space-y-2 border-l border-ink-700 pl-4">
      {plan.timeline.map((e, i) => (
        <li key={i} className="text-xs">
          <span className="absolute -left-1.5 mt-1 h-3 w-3 rounded-full border border-ink-600 bg-ink-800" />
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={KIND_TONE[e.kind] ?? "neutral"}>{e.kind}</Badge>
            <span className="text-paper-100">{e.title}</span>
            <span className="ml-auto font-mono text-[10px] text-paper-500">{fmtTime(e.at)}</span>
          </div>
          <div className="mt-0.5 break-all text-paper-500">{e.detail}</div>
        </li>
      ))}
    </ol>
  );
}

function Steps({
  plan,
  onDraft,
  drafting,
}: {
  plan: SniperPlan;
  onDraft: (channel: "email" | "sms" | "voice") => void;
  drafting: string | null;
}) {
  const { canWrite } = useSession();
  return (
    <div className="grid gap-3 lg:grid-cols-3">
      {plan.steps.map((s) => (
        <div
          key={s.order}
          className={`rounded-lg border p-3 text-xs ${
            s.authorized ? "border-ink-700 bg-ink-900" : "border-dashed border-ink-700 bg-ink-950 opacity-80"
          }`}
        >
          <div className="flex items-center gap-2">
            <span className="font-display text-lg text-brass-400">{s.order}</span>
            <span className="text-sm uppercase tracking-wider text-paper-100">{s.channel}</span>
            <span className="ml-auto">
              {s.authorized ? <Badge tone="good">authorized</Badge> : <Badge tone="bad">{s.refusal_reason}</Badge>}
            </span>
          </div>
          <div className="mt-2 text-paper-100">{s.pretext_title || "No built-in pretext"}</div>
          <div className="mt-1 flex flex-wrap gap-1">
            {s.mitre.map((m) => (
              <Badge key={m} tone="red">
                {m}
              </Badge>
            ))}
            {!s.contact_point && <Badge tone="warn">no contact point</Badge>}
          </div>
          {s.rationale.length > 0 && (
            <ul className="mt-2 list-disc space-y-0.5 pl-4 text-paper-300">
              {s.rationale.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          )}
          <p className="mt-2 text-paper-500">{s.awareness_note}</p>
          <p className="mt-2 text-emerald-300/90">{s.safety}</p>
          {canWrite && s.authorized && s.pretext_id && (
            <Button
              variant="ghost"
              className="mt-2 w-full text-xs"
              disabled={drafting !== null}
              onClick={() => onDraft(s.channel as "email" | "sms" | "voice")}
            >
              {drafting === s.channel ? "Drafting…" : "Draft pretext (mock assist)"}
            </Button>
          )}
        </div>
      ))}
    </div>
  );
}

export default function Sniper() {
  const { engagement, canWrite, commission } = useSession();
  const [targets, setTargets] = useState<Target[]>([]);
  const [targetId, setTargetId] = useState<number>(0);
  const [plan, setPlan] = useState<SniperPlan | null>(null);
  const [draft, setDraft] = useState<AssistDraft | null>(null);
  const [drafting, setDrafting] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [tick, setTick] = useState(0);

  const load = useCallback(async () => {
    if (!engagement) return;
    const t = await api.targets(engagement.id);
    setTargets(t.filter((x) => x.kind === "person"));
  }, [engagement]);

  useEffect(() => {
    load().catch(setError);
  }, [load]);

  useEffect(() => {
    if (!targetId && targets.length) setTargetId(targets[0].id);
  }, [targets, targetId]);

  if (!engagement) return <Empty>Select an engagement first.</Empty>;
  const allow = new Set(commission?.allowlist ?? []);

  const build = async () => {
    setBusy(true);
    setError(null);
    setPlan(null);
    setDraft(null);
    try {
      setPlan(await api.sniperPlan(targetId));
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
      setTick((t) => t + 1);
    }
  };

  const draftFor = async (channel: "email" | "sms" | "voice") => {
    setDrafting(channel);
    setError(null);
    try {
      setDraft(await api.assistDraft(targetId, "pretext_draft", channel));
    } catch (e) {
      setError(e);
    } finally {
      setDrafting(null);
      setTick((t) => t + 1);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-3xl text-paper-100">The Sniper</h1>
        <p className="mt-1 max-w-3xl text-sm text-paper-300">
          Single-target precision mode. Pick one commissioned subject: everything Jackal holds about them — dossier,
          simulation events, emulated chain runs, refusals — is fused into one timeline, then a tailored, benign
          multi-channel plan is proposed from the built-in pretexts. It plans; it never sends. Gated on{" "}
          <code>osint</code>, audited, and <span className="text-amber-300">fictional subjects only</span> — every
          contact point must be on a reserved documentation domain.
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <select
          className="rounded border border-ink-600 bg-ink-950 px-2 py-1.5 text-sm text-paper-100"
          value={targetId}
          onChange={(e) => {
            setTargetId(Number(e.target.value));
            setPlan(null);
            setDraft(null);
            setError(null);
          }}
        >
          {targets.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
              {allow.has(t.id) ? "" : " (not in scope)"}
            </option>
          ))}
        </select>
        {canWrite && (
          <Button onClick={build} disabled={busy || !targetId}>
            {busy ? "Planning…" : "Build precision plan"}
          </Button>
        )}
      </div>
      <ErrorNote error={error} />

      {plan && (
        <>
          <div className="grid gap-6 lg:grid-cols-[22rem_1fr]">
            <Card title={plan.subject.name} subtitle={`${plan.subject.title} · ${plan.subject.department} · ${plan.subject.org}`}>
              <div className="space-y-3 text-xs">
                <div>
                  <h3 className="uppercase tracking-wider text-paper-500">Fictional basis</h3>
                  <ul className="mt-1 font-mono text-emerald-300">
                    {plan.subject.fictional_basis.map((p) => (
                      <li key={p}>✓ {p}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h3 className="uppercase tracking-wider text-paper-500">
                    Summary · {plan.assist_backend} assist{plan.model_called ? "" : " (no model called)"}
                  </h3>
                  <pre className="mt-1 whitespace-pre-wrap rounded bg-ink-950 p-2 font-sans text-paper-300">{plan.summary}</pre>
                </div>
                <div>
                  <h3 className="uppercase tracking-wider text-paper-500">Pretext hooks</h3>
                  <ul className="mt-1 space-y-1">
                    {plan.hooks.slice(0, 8).map((h, i) => (
                      <li key={i}>
                        <Badge>{h.category}</Badge> <span className="text-paper-100">{h.value}</span>
                      </li>
                    ))}
                    {plan.hooks.length === 0 && <li className="text-paper-500">None yet.</li>}
                  </ul>
                </div>
                <p className="font-mono text-[10px] text-paper-500">
                  plan {short(plan.plan_sha256, 16)} · audit #{plan.audit_event_id}
                </p>
              </div>
            </Card>
            <Card title="Fused timeline" subtitle="Dossier, simulation, emulated chains and refusals — oldest first.">
              <Timeline plan={plan} />
            </Card>
          </div>
          <Card title="Precision plan" subtitle={plan.note}>
            <Steps plan={plan} onDraft={draftFor} drafting={drafting} />
          </Card>
          {draft && (
            <Card
              title="Draft (operator assist)"
              subtitle={`${draft.label} Backend: ${draft.backend}${draft.model_called ? "" : " — no model called"}.`}
            >
              <pre className="whitespace-pre-wrap rounded bg-ink-950 p-3 font-sans text-sm text-paper-100">{draft.text}</pre>
              <p className="mt-2 font-mono text-[10px] text-paper-500">
                {draft.sources.join(" · ")} · sha {short(draft.draft_sha256, 16)} · audit #{draft.audit_event_id}
              </p>
            </Card>
          )}
        </>
      )}

      <AuditLog engagementId={engagement.id} refreshKey={tick} limit={6} />
    </div>
  );
}
