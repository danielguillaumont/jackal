// The Translator: one Sigma rule shown as Sigma, KQL (Sentinel), SPL (Splunk) or an Elastic query.

import { useState } from "react";
import type { Translations } from "../api/client";

type Tab = "sigma" | "kql" | "splunk" | "elastic" | "esql";
const LABELS: Record<Tab, string> = {
  sigma: "Sigma",
  kql: "KQL",
  splunk: "SPL",
  elastic: "Elastic",
  esql: "ES|QL",
};

export default function QueryTabs({
  sigma,
  translations,
  size = "text-[11px]",
}: {
  sigma: string;
  translations: Translations | null;
  size?: string;
}) {
  const [tab, setTab] = useState<Tab>("sigma");
  const tabs: Tab[] = [
    "sigma",
    ...(translations?.kql ? (["kql", "splunk", "elastic", "esql"] as Tab[]) : []),
  ];
  const text = tab === "sigma" ? sigma : (translations?.[tab] ?? "");
  return (
    <div className="mt-1">
      <div className="flex gap-1">
        {tabs.map((t) => (
          <button
            key={t}
            type="button"
            onClick={() => setTab(t)}
            className={`rounded px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider ${
              tab === t ? "bg-ink-700 text-paper-100" : "text-paper-500 hover:bg-ink-800"
            }`}
          >
            {LABELS[t]}
          </button>
        ))}
      </div>
      <pre
        className={`mt-1 max-h-64 overflow-auto whitespace-pre-wrap rounded bg-ink-950 p-3 font-mono ${size} leading-relaxed text-sky-200`}
      >
        {text}
      </pre>
      {translations?.note && <p className="mt-1 text-[11px] text-paper-500">{translations.note}</p>}
    </div>
  );
}
