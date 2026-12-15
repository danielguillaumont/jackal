// The engagement's hash-chained audit log, with a "verify chain" button.

import { useCallback, useEffect, useState } from "react";
import { api, type AuditEvent, type ChainReport } from "../api/client";
import { Badge, Button, Card, Empty, ErrorNote, fmtTime, short } from "./ui";

export default function AuditLog({
  engagementId,
  refreshKey = 0,
  limit,
  moduleFilter,
}: {
  engagementId: number;
  refreshKey?: number;
  limit?: number;
  moduleFilter?: string;
}) {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [report, setReport] = useState<ChainReport | null>(null);
  const [error, setError] = useState<unknown>(null);

  const load = useCallback(() => {
    api
      .audit(engagementId)
      .then((ev) => setEvents(moduleFilter ? ev.filter((e) => e.module === moduleFilter) : ev))
      .catch(setError);
  }, [engagementId, moduleFilter]);

  useEffect(() => {
    load();
    setReport(null);
  }, [load, refreshKey]);

  const verify = async () => {
    setError(null);
    try {
      setReport(await api.verifyChain(engagementId));
      load();
    } catch (e) {
      setError(e);
    }
  };

  const shown = limit ? events.slice(0, limit) : events;
  return (
    <Card
      title="Audit chain"
      subtitle="Append-only. Each entry hashes the one before it."
      actions={
        <>
          {report &&
            (report.valid ? (
              <Badge tone="good">Chain intact · {report.events_checked} events</Badge>
            ) : (
              <Badge tone="bad">
                Break at #{report.first_break_id} · {report.reason}
              </Badge>
            ))}
          <Button variant="ghost" onClick={verify}>
            Verify chain
          </Button>
          <Button
            variant="ghost"
            title="Ed25519-sealed copy of the chain. Check it offline with scripts/verify_receipt.py."
            onClick={() =>
              api
                .downloadAuditReceipt(engagementId)
                .then(load)
                .catch(setError)
            }
          >
            Sealed receipt
          </Button>
        </>
      }
    >
      <ErrorNote error={error} />
      {shown.length === 0 ? (
        <Empty>No audit events yet.</Empty>
      ) : (
        <div className="max-h-96 overflow-auto">
          <table className="w-full text-left text-sm">
            <thead className="sticky top-0 bg-ink-900 text-xs uppercase tracking-wider text-paper-500">
              <tr>
                <th className="py-2 pr-3">#</th>
                <th className="py-2 pr-3">When</th>
                <th className="py-2 pr-3">Module</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Detail</th>
                <th className="py-2">Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-ink-800">
              {shown.map((e) => {
                const refused = e.action === "gate.refused";
                return (
                  <tr key={e.id} className={refused ? "bg-red-950/30" : ""}>
                    <td className="py-1.5 pr-3 font-mono text-xs text-paper-500">{e.id}</td>
                    <td className="py-1.5 pr-3 whitespace-nowrap text-xs text-paper-300">
                      {fmtTime(e.created_at)}
                    </td>
                    <td className="py-1.5 pr-3">
                      <Badge>{e.module}</Badge>
                    </td>
                    <td className={`py-1.5 pr-3 font-mono text-xs ${refused ? "text-red-300" : ""}`}>
                      {e.action}
                    </td>
                    <td className="max-w-md truncate py-1.5 pr-3 font-mono text-xs text-paper-500">
                      {refused ? String(e.payload.reason) : JSON.stringify(e.payload)}
                    </td>
                    <td className="py-1.5 font-mono text-xs text-paper-500" title={e.hash}>
                      {short(e.hash, 8)}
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
