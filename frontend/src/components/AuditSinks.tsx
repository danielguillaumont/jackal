// Audit streaming: send this engagement's audit chain to the client's SIEM as it happens.
import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type AuditSink } from "../api/client";
import { Badge, Button, Card, ErrorNote, Field, fmtTime, inputCls } from "./ui";

export default function AuditSinks({ eid }: { eid: number }) {
  const [sinks, setSinks] = useState<AuditSink[]>([]);
  const [name, setName] = useState("Client SIEM");
  const [url, setUrl] = useState("");
  const [format, setFormat] = useState("json");
  const [secret, setSecret] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [error, setError] = useState<unknown>(null);

  const load = useCallback(async () => setSinks(await api.auditSinks(eid)), [eid]);
  useEffect(() => {
    load().catch(setError);
  }, [load]);

  const act = async (fn: () => Promise<unknown>) => {
    setError(null);
    try {
      await fn();
      await load();
    } catch (e) {
      if (
        e instanceof ApiError &&
        (e.detail as { reason?: string })?.reason === "step_up_required"
      ) {
        setError(new Error("This needs a recent sign-in. Sign out and in again, then retry."));
        return;
      }
      setError(e);
    }
  };

  return (
    <Card
      title="Audit streaming"
      subtitle="Send every audit entry to the client's SIEM as it happens, signed and in chain order, so the record sits where the red team can't reach it."
    >
      <div className="space-y-3 text-sm">
        {sinks.map((s) => (
          <div key={s.id} className="flex flex-wrap items-center gap-2">
            <Badge tone={!s.enabled ? "neutral" : s.last_error ? "bad" : "good"}>
              {!s.enabled ? "stopped" : s.last_error ? "failing" : "streaming"}
            </Badge>
            <span className="text-paper-100">{s.name}</span>
            <code className="text-xs text-paper-400">{s.url}</code>
            <span className="text-paper-400">
              {s.format} · {s.delivered} sent · {s.pending} pending
              {s.last_delivery_at && ` · last ${fmtTime(s.last_delivery_at)}`}
            </span>
            {s.last_error && <span className="text-red-300">{s.last_error}</span>}
            {s.enabled && (
              <>
                <Button
                  variant="ghost"
                  onClick={() =>
                    act(async () => {
                      const r = await api.deliverAuditSink(s.id);
                      setNote(
                        `Sent ${r.sent}: ${r.status.replace("_", " ")}${r.error ? ` (${r.error})` : ""}`,
                      );
                    })
                  }
                >
                  Deliver now
                </Button>
                <Button variant="ghost" onClick={() => act(() => api.disableAuditSink(s.id))}>
                  Stop
                </Button>
              </>
            )}
          </div>
        ))}
        {note && <p className="text-paper-300">{note}</p>}
        <div className="flex flex-wrap items-end gap-3 border-t border-ink-700 pt-3">
          <Field label="Name">
            <input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label="HTTPS webhook">
            <input
              className={inputCls}
              placeholder="https://collector.client.example/jackal"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
          </Field>
          <Field label="Format">
            <select className={inputCls} value={format} onChange={(e) => setFormat(e.target.value)}>
              <option value="json">JSON</option>
              <option value="cef">CEF</option>
            </select>
          </Field>
          <Button
            disabled={!url.trim()}
            onClick={() =>
              act(async () => {
                const made = await api.createAuditSink(eid, { name, url, format });
                setSecret(made.secret);
                setUrl("");
              })
            }
          >
            Start streaming
          </Button>
        </div>
        {secret && (
          <p className="text-brass-300">
            Signing secret (shown once, give it to the receiver):{" "}
            <code className="select-all text-paper-100">{secret}</code>
          </p>
        )}
        <ErrorNote error={error} />
      </div>
    </Card>
  );
}
