// Step 1 — Commission: the signed authorization, its scope, the kill switch, the gate, the audit log.

import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  api,
  ApiError,
  CHANNELS,
  type AuthConfig,
  type Channel,
  type Commission,
  type Target,
} from "../api/client";
import ApiTokens from "../components/ApiTokens";
import AuditSinks from "../components/AuditSinks";
import CloseOut from "../components/CloseOut";
import AuditLog from "../components/AuditLog";
import { Badge, Button, Card, Empty, ErrorNote, Field, fmtTime, inputCls, short } from "../components/ui";
import { useSession } from "../session";
import { startSso } from "../sso";

function toLocalInput(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function CommissionCard({
  c,
  targets,
  onChange,
}: {
  c: Commission;
  targets: Target[];
  onChange: () => void;
}) {
  const { isLead, user, login, steppedUp, clearSteppedUp } = useSession();
  const [error, setError] = useState<unknown>(null);
  // How this operator steps up: their password, or a forced re-login at the identity provider.
  const [authConfig, setAuthConfig] = useState<AuthConfig | null>(null);
  useEffect(() => {
    api.authConfig().then(setAuthConfig).catch(() => undefined);
  }, []);
  const ssoStepUp =
    authConfig?.sso != null && (!authConfig.local_login || user?.local_password === false);
  // When a destructive action needs step-up, we stash it here and show a password confirm.
  const [pending, setPending] = useState<(() => Promise<unknown>) | null>(null);
  const [pwd, setPwd] = useState("");

  const run = async (fn: () => Promise<unknown>) => {
    await fn();
    onChange();
  };
  const act = async (fn: () => Promise<unknown>) => {
    setError(null);
    try {
      await run(fn);
    } catch (e) {
      if (e instanceof ApiError && e.status === 403 && (e.detail as { reason?: string })?.reason === "step_up_required") {
        setPending(() => fn); // hold the action; confirm with a fresh login below
        return;
      }
      setError(e);
    }
  };
  const confirmStepUp = async (ev: FormEvent) => {
    ev.preventDefault();
    if (!pending || !user) return;
    setError(null);
    try {
      await login(user.email, pwd); // re-authenticate → fresh token (iat), then retry
      await run(pending);
      setPending(null);
      setPwd("");
    } catch (e) {
      setError(e);
    }
  };
  const byId = new Map(targets.map((t) => [t.id, t]));
  const excluded = targets.filter((t) => !c.allowlist.includes(t.id));

  return (
    <Card
      title={`Commission #${c.id}`}
      subtitle={`Drafted ${fmtTime(c.created_at)}`}
      actions={
        <>
          <Badge tone={c.status === "active" ? "good" : c.status === "draft" ? "warn" : "bad"}>
            {c.status}
          </Badge>
          {c.signature_hash && (
            <Badge tone={c.signature_valid ? "good" : "bad"}>
              {c.signature_valid ? "signature valid" : "signature BROKEN"}
            </Badge>
          )}
        </>
      }
    >
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-4 text-sm">
          <div>
            <h3 className="text-xs uppercase tracking-wider text-paper-500">Scope</h3>
            <p className="mt-1 text-paper-100">{c.scope.summary ?? "—"}</p>
            {c.scope.objectives && (
              <ul className="mt-2 list-disc space-y-0.5 pl-5 text-paper-300">
                {c.scope.objectives.map((o) => (
                  <li key={o}>{o}</li>
                ))}
              </ul>
            )}
            {c.scope.exclusions && (
              <div className="mt-2">
                <span className="text-xs uppercase tracking-wider text-red-300">Exclusions</span>
                <ul className="mt-1 list-disc space-y-0.5 pl-5 text-paper-300">
                  {c.scope.exclusions.map((o) => (
                    <li key={o}>{o}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
          <div>
            <h3 className="text-xs uppercase tracking-wider text-paper-500">Rules of engagement</h3>
            <pre className="mt-1 whitespace-pre-wrap font-sans text-paper-300">{c.roe_text}</pre>
          </div>
        </div>
        <div className="space-y-4 text-sm">
          <div>
            <h3 className="text-xs uppercase tracking-wider text-paper-500">Window</h3>
            <p className="mt-1 font-mono text-xs">
              {fmtTime(c.valid_from)} → {fmtTime(c.valid_to)}
            </p>
          </div>
          <div>
            <h3 className="text-xs uppercase tracking-wider text-paper-500">Channels</h3>
            <div className="mt-1 flex flex-wrap gap-1.5">
              {c.channels.map((ch) => (
                <Badge key={ch} tone="brass">
                  {ch}
                </Badge>
              ))}
            </div>
          </div>
          <div>
            <h3 className="text-xs uppercase tracking-wider text-paper-500">
              Allowlist ({c.allowlist.length})
            </h3>
            <ul className="mt-1 space-y-0.5">
              {c.allowlist.map((id) => (
                <li key={id} className="text-paper-100">
                  <span className="text-emerald-400">●</span> {byId.get(id)?.name ?? `#${id}`}
                </li>
              ))}
              {excluded.map((t) => (
                <li key={t.id} className="text-paper-500 line-through">
                  <span className="text-red-400 no-underline">●</span> {t.name} — not in scope
                </li>
              ))}
            </ul>
          </div>
          <div>
            <h3 className="text-xs uppercase tracking-wider text-paper-500">Signature</h3>
            <p className="mt-1 text-paper-300">
              {c.signed_by_name ? `${c.signed_by_name} · ${fmtTime(c.signed_at)}` : "Unsigned"}
            </p>
            <p className="font-mono text-xs text-paper-500" title={c.signature_hash ?? ""}>
              HMAC-SHA256 {short(c.signature_hash, 24)}
            </p>
            {c.status !== "draft" && (
              <button
                className="mt-1 text-xs text-brass-400 underline-offset-2 hover:underline"
                title="The commission under Jackal's Ed25519 seal, verifiable offline with scripts/verify_receipt.py"
                onClick={() => api.downloadCommissionSeal(c.id).catch(setError)}
              >
                Download Ed25519 seal
              </button>
            )}
          </div>
        </div>
      </div>

      <ErrorNote error={error} />

      {isLead && (
        <div className="mt-6 flex flex-wrap items-center gap-3 border-t border-ink-700 pt-4">
          {c.status === "draft" && (
            <Button onClick={() => act(() => api.signCommission(c.id))}>Sign commission</Button>
          )}
          {c.status === "active" && (
            <>
              <Button
                variant={c.kill_switch_engaged ? "ghost" : "danger"}
                onClick={() => act(() => api.killSwitch(c.id, !c.kill_switch_engaged))}
              >
                {c.kill_switch_engaged ? "Release kill switch" : "Engage kill switch"}
              </Button>
              <Button variant="ghost" onClick={() => act(() => api.revokeCommission(c.id))}>
                Revoke
              </Button>
            </>
          )}
          {c.kill_switch_engaged && (
            <span className="text-sm text-red-300">All operational actions are halted.</span>
          )}
          {steppedUp && !pending && (
            <span className="flex w-full items-center gap-2 text-sm text-brass-300">
              You signed in again at your identity provider. Repeat the action to confirm it.
              <Button type="button" variant="ghost" onClick={clearSteppedUp}>
                Dismiss
              </Button>
            </span>
          )}
          {pending && ssoStepUp && authConfig?.sso && (
            <span className="flex w-full flex-wrap items-center gap-2">
              <span className="text-sm text-brass-300">
                Step-up required: sign in again at your identity provider, then repeat the action.
              </span>
              <Button
                type="button"
                onClick={() => {
                  if (authConfig.sso)
                    void startSso(authConfig.sso, {
                      stepUp: true,
                      returnTo: window.location.pathname,
                    });
                }}
              >
                Sign in again
              </Button>
              <Button type="button" variant="ghost" onClick={() => setPending(null)}>
                Cancel
              </Button>
            </span>
          )}
          {pending && !ssoStepUp && (
            <form onSubmit={confirmStepUp} className="flex w-full flex-wrap items-center gap-2">
              <span className="text-sm text-brass-300">
                Step-up required — re-enter your password to confirm this sensitive action.
              </span>
              <input
                type="password"
                autoFocus
                value={pwd}
                onChange={(e) => setPwd(e.target.value)}
                className={`${inputCls} max-w-[16rem]`}
                placeholder="Password"
                aria-label="Confirm password"
              />
              <Button type="submit">Confirm</Button>
              <Button
                type="button"
                variant="ghost"
                onClick={() => {
                  setPending(null);
                  setPwd("");
                }}
              >
                Cancel
              </Button>
            </form>
          )}
        </div>
      )}
    </Card>
  );
}

function DraftForm({ eid, targets, onDone }: { eid: number; targets: Target[]; onDone: () => void }) {
  const now = new Date();
  const [summary, setSummary] = useState("");
  const [roe, setRoe] = useState(
    "Simulated phishing only; links resolve to a static awareness page. No credential capture.",
  );
  const [allow, setAllow] = useState<number[]>([]);
  const [channels, setChannels] = useState<Channel[]>(["osint", "email"]);
  const [from, setFrom] = useState(toLocalInput(now));
  const [to, setTo] = useState(toLocalInput(new Date(now.getTime() + 14 * 864e5)));
  const [error, setError] = useState<unknown>(null);

  const toggle = <T,>(list: T[], v: T) => (list.includes(v) ? list.filter((x) => x !== v) : [...list, v]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await api.draftCommission(eid, {
        scope: { summary },
        roe_text: roe,
        allowlist: allow,
        channels,
        valid_from: new Date(from).toISOString(),
        valid_to: new Date(to).toISOString(),
      });
      onDone();
    } catch (err) {
      setError(err);
    }
  };

  return (
    <Card title="Draft a commission" subtitle="A lead must sign it before anything operational runs.">
      <form onSubmit={submit} className="grid gap-4 lg:grid-cols-2">
        <div className="space-y-3">
          <Field label="Scope summary">
            <input className={inputCls} value={summary} onChange={(e) => setSummary(e.target.value)} />
          </Field>
          <Field label="Rules of engagement">
            <textarea className={`${inputCls} h-28`} value={roe} onChange={(e) => setRoe(e.target.value)} />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Valid from">
              <input type="datetime-local" className={inputCls} value={from} onChange={(e) => setFrom(e.target.value)} />
            </Field>
            <Field label="Valid to">
              <input type="datetime-local" className={inputCls} value={to} onChange={(e) => setTo(e.target.value)} />
            </Field>
          </div>
        </div>
        <div className="space-y-3">
          <Field label="Allowlist">
            <div className="space-y-1 rounded border border-ink-700 p-2">
              {targets.length === 0 && <span className="text-sm text-paper-500">Add targets first.</span>}
              {targets.map((t) => (
                <label key={t.id} className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={allow.includes(t.id)} onChange={() => setAllow(toggle(allow, t.id))} />
                  {t.name} <span className="text-paper-500">· {t.org}</span>
                </label>
              ))}
            </div>
          </Field>
          <Field label="Channels">
            <div className="flex flex-wrap gap-3">
              {CHANNELS.map((ch) => (
                <label key={ch} className="flex items-center gap-1.5 text-sm">
                  <input type="checkbox" checked={channels.includes(ch)} onChange={() => setChannels(toggle(channels, ch))} />
                  {ch}
                </label>
              ))}
            </div>
          </Field>
          <ErrorNote error={error} />
          <Button type="submit" disabled={allow.length === 0 || channels.length === 0}>
            Save draft
          </Button>
        </div>
      </form>
    </Card>
  );
}

function GateProbe({ targets, onDone }: { targets: Target[]; onDone: () => void }) {
  const { canWrite } = useSession();
  const [targetId, setTargetId] = useState<number>(targets[0]?.id ?? 0);
  const [channel, setChannel] = useState<Channel>("email");
  const [result, setResult] = useState<unknown>(null);
  const [ok, setOk] = useState<string | null>(null);

  useEffect(() => {
    if (!targetId && targets[0]) setTargetId(targets[0].id);
  }, [targets, targetId]);

  const probe = async () => {
    setResult(null);
    setOk(null);
    try {
      const r = await api.gateCheck(targetId, channel);
      setOk(`Authorized under commission #${r.commission_id}.`);
    } catch (e) {
      setResult(e);
    }
    onDone();
  };

  return (
    <Card title="Gate probe" subtitle="Ask the gate whether an action would be allowed. Every decision is audited.">
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Target">
          <select className={inputCls} value={targetId} onChange={(e) => setTargetId(Number(e.target.value))}>
            {targets.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Channel">
          <select className={inputCls} value={channel} onChange={(e) => setChannel(e.target.value as Channel)}>
            {CHANNELS.map((c) => (
              <option key={c}>{c}</option>
            ))}
          </select>
        </Field>
        <Button onClick={probe} disabled={!canWrite || !targetId}>
          Probe gate
        </Button>
      </div>
      <div className="mt-4">
        {ok && (
          <p className="rounded border border-emerald-800 bg-emerald-950/40 px-3 py-2 text-sm text-emerald-300">{ok}</p>
        )}
        <ErrorNote error={result} />
      </div>
    </Card>
  );
}

function Targets({ eid, targets, onDone }: { eid: number; targets: Target[]; onDone: () => void }) {
  const { canWrite } = useSession();
  const [name, setName] = useState("");
  const [org, setOrg] = useState("");
  const [error, setError] = useState<unknown>(null);
  const add = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await api.addTarget(eid, { kind: "person", name, org });
      setName("");
      onDone();
    } catch (err) {
      setError(err);
    }
  };
  return (
    <Card title="Targets" subtitle="Fictional people and organizations defined for this engagement.">
      {targets.length === 0 ? (
        <Empty>No targets yet.</Empty>
      ) : (
        <ul className="divide-y divide-ink-800 text-sm">
          {targets.map((t) => (
            <li key={t.id} className="flex items-center justify-between py-1.5">
              <span>
                {t.name} <span className="text-paper-500">· {String(t.attributes.title ?? t.org)}</span>
              </span>
              <Badge>{t.kind}</Badge>
            </li>
          ))}
        </ul>
      )}
      {canWrite && (
        <form onSubmit={add} className="mt-4 flex gap-2">
          <input className={inputCls} placeholder="Name" value={name} onChange={(e) => setName(e.target.value)} />
          <input className={inputCls} placeholder="Org" value={org} onChange={(e) => setOrg(e.target.value)} />
          <Button type="submit" disabled={!name}>
            Add
          </Button>
        </form>
      )}
      <ErrorNote error={error} />
    </Card>
  );
}

function NewEngagement() {
  const { refreshEngagements, selectEngagement, canWrite } = useSession();
  const [name, setName] = useState("");
  const [client, setClient] = useState("");
  const [error, setError] = useState<unknown>(null);
  if (!canWrite) return null;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const eng = await api.createEngagement(name, client);
      await refreshEngagements();
      selectEngagement(eng.id);
      setName("");
      setClient("");
    } catch (err) {
      setError(err);
    }
  };
  return (
    <Card title="New engagement">
      <form onSubmit={submit} className="flex flex-wrap gap-2">
        <input className={`${inputCls} max-w-xs`} placeholder="Engagement name" value={name} onChange={(e) => setName(e.target.value)} />
        <input className={`${inputCls} max-w-xs`} placeholder="Client" value={client} onChange={(e) => setClient(e.target.value)} />
        <Button type="submit" disabled={!name || !client}>
          Create
        </Button>
      </form>
      <ErrorNote error={error} />
    </Card>
  );
}

export default function CommissionView() {
  const { engagement, refreshCommission, canWrite, isLead } = useSession();
  const [commissions, setCommissions] = useState<Commission[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [tick, setTick] = useState(0);
  const [showDraft, setShowDraft] = useState(false);

  const load = useCallback(async () => {
    if (!engagement) return;
    const [c, t] = await Promise.all([api.commissions(engagement.id), api.targets(engagement.id)]);
    setCommissions(c);
    setTargets(t);
  }, [engagement]);

  useEffect(() => {
    load().catch(() => undefined);
  }, [load, tick]);

  const changed = () => {
    setTick((t) => t + 1);
    refreshCommission().catch(() => undefined);
  };

  if (!engagement) {
    return (
      <div className="space-y-6">
        <Intro />
        <NewEngagement />
      </div>
    );
  }

  const current = [...commissions].reverse();
  return (
    <div className="space-y-6">
      <Intro />
      {current.length === 0 && <Empty>No commission yet. Nothing operational can run.</Empty>}
      {current.map((c) => (
        <CommissionCard key={c.id} c={c} targets={targets} onChange={changed} />
      ))}
      <div className="grid gap-6 xl:grid-cols-2">
        <GateProbe targets={targets} onDone={changed} />
        <Targets eid={engagement.id} targets={targets} onDone={changed} />
      </div>
      {canWrite && <ApiTokens eid={engagement.id} />}
      {isLead && <AuditSinks eid={engagement.id} />}
      <CloseOut engagement={engagement} isLead={isLead} onChange={changed} />
      {canWrite &&
        (showDraft ? (
          <DraftForm
            eid={engagement.id}
            targets={targets}
            onDone={() => {
              setShowDraft(false);
              changed();
            }}
          />
        ) : (
          <Button variant="ghost" onClick={() => setShowDraft(true)}>
            + Draft another commission
          </Button>
        ))}
      <AuditLog engagementId={engagement.id} refreshKey={tick} />
      <NewEngagement />
    </div>
  );
}

function Intro() {
  return (
    <div>
      <h1 className="font-display text-3xl text-paper-100">The Commission</h1>
      <p className="mt-1 max-w-3xl text-sm text-paper-300">
        The signed authorization at Jackal's spine. Every operational action — recon, pretexting, launching a
        campaign — must be covered by an active commission for that target, channel and time window, or it is
        refused and the refusal is logged. <span className="text-brass-400">Nothing runs without this.</span>
      </p>
    </div>
  );
}
