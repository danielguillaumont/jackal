// Step 3 — The Legend: invented personas, the live consistency linter, pairing, retirement.

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  api,
  type LintResult,
  type Persona,
  type PersonaCreate,
} from "../api/client";
import AuditLog from "../components/AuditLog";
import { Badge, Button, Card, Empty, ErrorNote, Field, inputCls } from "../components/ui";
import { useSession } from "../session";

const BLANK: PersonaCreate = {
  name: "",
  cover_role: "",
  cover_org: "",
  backstory: "",
  facts: {},
  writing_style: {
    formality: "formal",
    greeting: "Good afternoon",
    sign_off: "Kind regards",
    signature_phrases: [],
    forbidden_phrases: ["urgent gift card"],
    spelling: "british",
    uses_emoji: false,
    max_sentence_words: 30,
  },
  voice_tone: { pace: "measured", register_desc: "", phrases: [], avoid: [] },
  accounts: [],
  fictional_attestation: false,
};

const SEV_TONE = { error: "bad", warning: "warn", info: "neutral" } as const;

function Linter({ persona }: { persona: Persona }) {
  const { canWrite } = useSession();
  const [message, setMessage] = useState(
    "hey — just wanna confirm we should organize the gift card asap 🎯",
  );
  const [result, setResult] = useState<LintResult | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  // Re-lint shortly after the operator stops typing: the slip is caught live in the demo.
  useEffect(() => {
    if (!canWrite || !message.trim()) {
      setResult(null);
      return;
    }
    const t = setTimeout(() => {
      setBusy(true);
      api
        .lintPersona(persona.id, message)
        .then(setResult)
        .catch(setError)
        .finally(() => setBusy(false));
    }, 400);
    return () => clearTimeout(t);
  }, [message, persona.id, canWrite]);

  return (
    <Card
      title="Consistency linter"
      subtitle={`Checks a draft against ${persona.name}'s own declared style profile.`}
      actions={
        result ? (
          <Badge tone={result.consistent ? "good" : "bad"}>
            {result.consistent ? "on-legend" : `${result.issues.length} issue(s)`}
          </Badge>
        ) : busy ? (
          <Badge>checking…</Badge>
        ) : null
      }
    >
      <Field label="Draft message">
        <textarea
          className={`${inputCls} h-28`}
          value={message}
          onChange={(e) => setMessage(e.target.value)}
          placeholder="Draft a message as this persona…"
        />
      </Field>
      <ErrorNote error={error} />
      <div className="mt-3 space-y-2">
        {result && result.issues.length === 0 && (
          <p className="text-sm text-emerald-300">No deviations from the declared profile.</p>
        )}
        {result?.issues.map((i, n) => (
          <div key={n} className="flex items-start gap-3 rounded border border-ink-700 bg-ink-950 p-2">
            <Badge tone={SEV_TONE[i.severity]}>{i.severity}</Badge>
            <div className="min-w-0">
              <div className="text-sm text-paper-100">{i.message}</div>
              <div className="font-mono text-xs text-paper-500">
                {i.rule}
                {i.excerpt && <> · “{i.excerpt}”</>}
              </div>
            </div>
          </div>
        ))}
      </div>
    </Card>
  );
}

function PersonaDetail({
  persona,
  all,
  onChange,
}: {
  persona: Persona;
  all: Persona[];
  onChange: () => void;
}) {
  const { canWrite } = useSession();
  const [error, setError] = useState<unknown>(null);
  const [partner, setPartner] = useState<number>(0);
  const style = persona.writing_style;
  const pairable = all.filter((p) => p.id !== persona.id && p.status === "active");

  const act = async (fn: () => Promise<unknown>) => {
    setError(null);
    try {
      await fn();
      onChange();
    } catch (e) {
      setError(e);
    }
  };

  return (
    <div className="space-y-6">
      <Card
        title={persona.name}
        subtitle={`${persona.cover_role || "—"}${persona.cover_org ? ` · ${persona.cover_org}` : ""}`}
        actions={
          <>
            <Badge tone={persona.status === "active" ? "good" : "neutral"}>{persona.status}</Badge>
            {persona.pair_role && <Badge tone="brass">{persona.pair_role}</Badge>}
          </>
        }
      >
        <div className="grid gap-6 lg:grid-cols-2 text-sm">
          <div className="space-y-3">
            <div>
              <h3 className="text-xs uppercase tracking-wider text-paper-500">Backstory</h3>
              <p className="mt-1 text-paper-300">{persona.backstory || "—"}</p>
            </div>
            <div>
              <h3 className="text-xs uppercase tracking-wider text-paper-500">Claimed facts</h3>
              <ul className="mt-1 space-y-0.5 font-mono text-xs text-paper-300">
                {Object.entries(persona.facts).map(([k, v]) => (
                  <li key={k}>
                    {k}: <span className="text-paper-100">{v}</span>
                  </li>
                ))}
                {Object.keys(persona.facts).length === 0 && <li className="text-paper-500">none</li>}
              </ul>
            </div>
          </div>
          <div className="space-y-3">
            <div>
              <h3 className="text-xs uppercase tracking-wider text-paper-500">Writing style</h3>
              <div className="mt-1 flex flex-wrap gap-1.5">
                <Badge>{style.formality}</Badge>
                <Badge>{style.spelling}</Badge>
                <Badge>{style.uses_emoji ? "emoji ok" : "no emoji"}</Badge>
                <Badge>≤{style.max_sentence_words} words</Badge>
              </div>
              <p className="mt-2 text-xs text-paper-300">
                “{style.greeting}” … “{style.sign_off}”
              </p>
              {style.forbidden_phrases.length > 0 && (
                <p className="mt-1 text-xs text-red-300">avoids: {style.forbidden_phrases.join(", ")}</p>
              )}
            </div>
            <div>
              <h3 className="text-xs uppercase tracking-wider text-paper-500">Controlled accounts (T1585)</h3>
              <ul className="mt-1 space-y-0.5 font-mono text-xs">
                {persona.accounts.map((a, i) => (
                  <li key={i} className={a.handle === "[scrubbed]" ? "text-paper-500" : "text-paper-300"}>
                    {a.platform}: {a.handle} <span className="text-paper-500">({a.status})</span>
                  </li>
                ))}
                {persona.accounts.length === 0 && <li className="text-paper-500">none</li>}
              </ul>
            </div>
          </div>
        </div>

        <ErrorNote error={error} />
        {canWrite && persona.status === "active" && (
          <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-ink-700 pt-4">
            {!persona.paired_persona_id && pairable.length > 0 && (
              <>
                <select
                  className={`${inputCls} max-w-xs`}
                  value={partner}
                  onChange={(e) => setPartner(Number(e.target.value))}
                >
                  <option value={0}>Pair with…</option>
                  {pairable.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
                <Button
                  variant="ghost"
                  disabled={!partner}
                  onClick={() => act(() => api.pairPersona(persona.id, partner, "good_cop"))}
                >
                  Pair (good cop / bad cop)
                </Button>
              </>
            )}
            <Button variant="danger" onClick={() => act(() => api.retirePersona(persona.id))}>
              Retire (“go to ground”)
            </Button>
          </div>
        )}
      </Card>
      <Linter persona={persona} />
    </div>
  );
}

function NewPersona({ eid, onDone }: { eid: number; onDone: () => void }) {
  const [draft, setDraft] = useState<PersonaCreate>(BLANK);
  const [error, setError] = useState<unknown>(null);
  const set = (patch: Partial<PersonaCreate>) => setDraft((d) => ({ ...d, ...patch }));

  const submit = async () => {
    setError(null);
    try {
      await api.createPersona(eid, draft);
      setDraft(BLANK);
      onDone();
    } catch (e) {
      setError(e);
    }
  };

  return (
    <Card title="Invent a persona" subtitle="Fictional legends only — no real person is represented.">
      <div className="grid gap-3 lg:grid-cols-2">
        <Field label="Name (invented)">
          <input className={inputCls} value={draft.name} onChange={(e) => set({ name: e.target.value })} />
        </Field>
        <Field label="Cover role">
          <input className={inputCls} value={draft.cover_role} onChange={(e) => set({ cover_role: e.target.value })} />
        </Field>
        <Field label="Cover org">
          <input className={inputCls} value={draft.cover_org} onChange={(e) => set({ cover_org: e.target.value })} />
        </Field>
        <Field label="Formality">
          <select
            className={inputCls}
            value={draft.writing_style.formality}
            onChange={(e) =>
              set({ writing_style: { ...draft.writing_style, formality: e.target.value as "formal" } })
            }
          >
            <option value="formal">formal</option>
            <option value="neutral">neutral</option>
            <option value="casual">casual</option>
          </select>
        </Field>
      </div>
      <Field label="Backstory">
        <textarea
          className={`${inputCls} h-20 mt-3`}
          value={draft.backstory}
          onChange={(e) => set({ backstory: e.target.value })}
        />
      </Field>
      <label className="mt-3 flex items-center gap-2 text-sm text-paper-300">
        <input
          type="checkbox"
          checked={draft.fictional_attestation}
          onChange={(e) => set({ fictional_attestation: e.target.checked })}
        />
        I attest this persona is <strong className="text-paper-100">invented</strong> and impersonates no real
        individual.
      </label>
      <ErrorNote error={error} />
      <Button className="mt-3" disabled={!draft.name || !draft.fictional_attestation} onClick={submit}>
        Create persona
      </Button>
    </Card>
  );
}

export default function Legend() {
  const { engagement, canWrite } = useSession();
  const [personas, setPersonas] = useState<Persona[]>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const [tick, setTick] = useState(0);
  const [showNew, setShowNew] = useState(false);

  const load = useCallback(async () => {
    if (!engagement) return;
    const list = await api.personas(engagement.id);
    setPersonas(list);
    setSelected((cur) => cur ?? list[0]?.id ?? null);
  }, [engagement]);

  useEffect(() => {
    load().catch(() => undefined);
  }, [load, tick]);

  const current = useMemo(() => personas.find((p) => p.id === selected) ?? null, [personas, selected]);
  const changed = () => setTick((t) => t + 1);

  if (!engagement) return <Empty>Select an engagement first.</Empty>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-3xl text-paper-100">The Legend</h1>
        <p className="mt-1 max-w-3xl text-sm text-paper-300">
          Build and maintain <span className="text-brass-400">invented</span> operator personas. The consistency
          linter checks a draft against the persona's own declared voice, so a slip is caught before it burns
          the legend. Jackal never represents a real person.
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-[16rem_1fr]">
        <Card title="Personas" actions={canWrite ? <Button variant="ghost" onClick={() => setShowNew((s) => !s)}>+ New</Button> : null}>
          {personas.length === 0 ? (
            <Empty>No personas yet.</Empty>
          ) : (
            <ul className="space-y-1">
              {personas.map((p) => (
                <li key={p.id}>
                  <button
                    onClick={() => setSelected(p.id)}
                    className={`flex w-full items-center justify-between rounded px-2 py-1.5 text-left text-sm ${
                      selected === p.id ? "bg-ink-700" : "hover:bg-ink-800"
                    }`}
                  >
                    <span>{p.name}</span>
                    <Badge tone={p.status === "active" ? "good" : "neutral"}>{p.status}</Badge>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <div className="space-y-6">
          {showNew && canWrite && (
            <NewPersona
              eid={engagement.id}
              onDone={() => {
                setShowNew(false);
                changed();
              }}
            />
          )}
          {current ? (
            <PersonaDetail persona={current} all={personas} onChange={changed} />
          ) : (
            !showNew && <Empty>Select or invent a persona.</Empty>
          )}
        </div>
      </div>
      <AuditLog engagementId={engagement.id} refreshKey={tick} limit={8} moduleFilter="legend" />
    </div>
  );
}
