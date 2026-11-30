// Small presentational primitives shared by every view.

import type { ButtonHTMLAttributes, ReactNode } from "react";
import { ApiError, type GateRefusal } from "../api/client";

export function Card({
  title,
  subtitle,
  actions,
  children,
  className = "",
}: {
  title?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`rounded-lg border border-ink-700 bg-ink-900 ${className}`}>
      {(title || actions) && (
        <header className="flex items-start justify-between gap-4 border-b border-ink-700 px-5 py-3">
          <div>
            {title && <h2 className="font-display text-lg text-paper-100">{title}</h2>}
            {subtitle && <p className="text-xs text-paper-500">{subtitle}</p>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className="p-5">{children}</div>
    </section>
  );
}

type Tone = "neutral" | "good" | "bad" | "warn" | "brass" | "red" | "blue";
const TONES: Record<Tone, string> = {
  neutral: "bg-ink-700 text-paper-300",
  good: "bg-emerald-900/60 text-emerald-300",
  bad: "bg-red-900/60 text-red-300",
  warn: "bg-amber-900/60 text-amber-300",
  brass: "bg-brass-500/20 text-brass-400",
  red: "bg-red-team/20 text-red-300",
  blue: "bg-blue-team/20 text-sky-300",
};

export function Badge({ tone = "neutral", children }: { tone?: Tone; children: ReactNode }) {
  return (
    <span
      className={`inline-flex items-center rounded px-2 py-0.5 font-mono text-[11px] uppercase tracking-wider ${TONES[tone]}`}
    >
      {children}
    </span>
  );
}

type Variant = "primary" | "ghost" | "danger";
const VARIANTS: Record<Variant, string> = {
  primary: "bg-brass-500 text-ink-950 hover:bg-brass-400",
  ghost: "border border-ink-600 text-paper-300 hover:bg-ink-800",
  danger: "bg-red-700 text-white hover:bg-red-600",
};

export function Button({
  variant = "primary",
  className = "",
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant }) {
  return (
    <button
      {...rest}
      className={`rounded px-3 py-1.5 text-sm font-medium transition disabled:cursor-not-allowed disabled:opacity-40 ${VARIANTS[variant]} ${className}`}
    />
  );
}

export const inputCls =
  "w-full rounded border border-ink-600 bg-ink-950 px-2.5 py-1.5 text-sm text-paper-100 placeholder:text-paper-500 focus:border-brass-500 focus:outline-none";

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="block space-y-1">
      <span className="text-xs uppercase tracking-wider text-paper-500">{label}</span>
      {children}
    </label>
  );
}

const REASON_COPY: Record<GateRefusal["reason"], string> = {
  no_active_commission: "No active, signed commission covers this engagement.",
  out_of_scope_target: "This target is not on the commission's allowlist.",
  channel_not_authorized: "The commission does not authorize this channel.",
  window_expired: "The commission's authorized time window does not include now.",
  kill_switch: "The engagement lead has engaged the kill switch.",
  non_fictional_target:
    "Sniper mode targets fictional subjects only: every contact point must be on a reserved documentation domain.",
  unsupported_target: "This target is not supported by this mode (e.g. Mirage runs only against the bundled demo agent).",
};

/** The legible refusal path: shown whenever the authorization gate says no. */
export function RefusalBanner({ refusal }: { refusal: GateRefusal }) {
  return (
    <div
      role="alert"
      className="rounded-lg border border-red-700 bg-red-950/50 p-4 text-sm text-red-200"
    >
      <div className="flex items-center gap-3">
        <span className="font-display text-base text-red-300">Refused by the Commission gate</span>
        <Badge tone="bad">{refusal.reason}</Badge>
      </div>
      <p className="mt-2">{REASON_COPY[refusal.reason]}</p>
      <p className="mt-1 font-mono text-xs text-red-300/80">
        {refusal.action} · target #{refusal.target_id} · channel {refusal.channel} · {refusal.message}
        {refusal.audit_event_id !== null && <> · logged as audit event #{refusal.audit_event_id}</>}
      </p>
    </div>
  );
}

/** Renders an API error: gate refusals get the full banner, everything else a short line. */
export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  if (error instanceof ApiError && error.refusal) return <RefusalBanner refusal={error.refusal} />;
  const msg = error instanceof Error ? error.message : String(error);
  return <p className="rounded border border-red-800 bg-red-950/40 px-3 py-2 text-sm text-red-300">{msg}</p>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="py-6 text-center text-sm text-paper-500">{children}</p>;
}

export function fmtTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function short(hash: string | null | undefined, n = 10): string {
  return hash ? `${hash.slice(0, n)}…` : "—";
}
