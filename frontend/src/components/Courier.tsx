// The Courier: bring a real phishing simulation's results (GoPhish) into the campaign.
// Captured form data is stripped here, in the browser, before anything is uploaded — and the
// server refuses any export that still carries it (CLAUDE.md §2.1).

import { useState } from "react";
import { api, type Campaign, type CourierReport } from "../api/client";
import { Badge, Button, Card, ErrorNote } from "./ui";

/** Minimal RFC 4180 CSV parser: quoted fields, doubled quotes, newlines inside quotes. */
function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') {
        field += '"';
        i++;
      } else if (c === '"') quoted = false;
      else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") {
      row.push(field);
      field = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else field += c;
  }
  if (field !== "" || row.length) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => r.some((f) => f !== ""));
}

const csvCell = (v: string) => (/[",\n\r]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);

/** Drop every `details` value (where GoPhish keeps submitted form data) before upload. */
export function stripDetails(text: string): string {
  const t = text.replace(/^\uFEFF/, "").trim();
  if (t.startsWith("{") || t.startsWith("[")) {
    const doc = JSON.parse(t);
    const timeline: unknown[] | undefined = Array.isArray(doc) ? doc : doc?.timeline;
    if (Array.isArray(timeline)) {
      for (const ev of timeline) if (ev && typeof ev === "object") delete (ev as Record<string, unknown>).details;
    }
    return JSON.stringify(doc);
  }
  const rows = parseCsv(t);
  if (rows.length === 0) return t;
  const drop = rows[0].findIndex((h) => h.trim().toLowerCase() === "details");
  if (drop < 0) return t;
  return rows.map((r) => r.filter((_, i) => i !== drop).map(csvCell).join(",")).join("\n");
}

export default function Courier({ campaign, onImported }: { campaign: Campaign; onImported: () => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [report, setReport] = useState<CourierReport | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  if (campaign.channel !== "email") return null;

  const run = async () => {
    if (!file) return;
    setBusy(true);
    setError(null);
    try {
      const body = stripDetails(await file.text());
      setReport(await api.courierImport(campaign.id, body));
      onImported();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  const refused = report ? Object.entries(report.refused) : [];
  return (
    <Card
      title="The Courier — import real results"
      subtitle="Delivered this campaign through GoPhish? Import its results JSON, raw-events CSV or results CSV. Recipients are matched by email; every event is checked against the commission at the time it happened. Submitted form data is stripped in your browser before upload and is never accepted."
    >
      <div className="flex flex-wrap items-center gap-3">
        <input
          type="file"
          accept=".json,.csv"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          className="text-xs text-paper-300"
        />
        <Button onClick={run} disabled={busy || !file}>
          {busy ? "Importing…" : "Import results"}
        </Button>
      </div>
      {error ? <ErrorNote error={error} /> : null}
      {report && (
        <div className="mt-3 space-y-2 text-sm text-paper-300">
          <div className="flex flex-wrap gap-2">
            {Object.entries(report.imported).map(([k, v]) => (
              <Badge key={k} tone={v ? "good" : "neutral"}>
                {k} {v}
              </Badge>
            ))}
            {report.duplicates > 0 && <Badge>{report.duplicates} duplicates</Badge>}
            {report.submitted_as_clicked > 0 && (
              <Badge tone="warn">{report.submitted_as_clicked} submissions recorded as clicks</Badge>
            )}
          </div>
          {refused.length > 0 && (
            <p className="text-red-300">
              Refused by the gate: {refused.map(([k, v]) => `${k} ${v}`).join(", ")}
              {report.refused_emails.length > 0 && ` (${report.refused_emails.join(", ")})`}
            </p>
          )}
          <p className="text-xs text-paper-500">
            {report.format} · {report.rows} events · audit #{report.audit_event_id}
          </p>
        </div>
      )}
    </Card>
  );
}
