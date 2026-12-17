// Close-out: close the engagement, hold it for legal reasons, or destroy the personal data it
// collected and get a sealed destruction certificate. Disposal is irreversible, so it asks for
// the engagement's name and a recent sign-in.
import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type DisposalState, type Engagement } from "../api/client";
import { Badge, Button, Card, ErrorNote, Field, fmtTime, inputCls } from "./ui";

const TONE: Record<DisposalState["state"], "good" | "warn" | "bad" | "neutral"> = {
  open: "neutral",
  closed: "neutral",
  due: "warn",
  on_hold: "warn",
  disposed: "good",
};

export default function CloseOut({
  engagement,
  isLead,
  onChange,
}: {
  engagement: Engagement;
  isLead: boolean;
  onChange: () => void;
}) {
  const eid = engagement.id;
  const [st, setSt] = useState<DisposalState | null>(null);
  const [reason, setReason] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<unknown>(null);

  const load = useCallback(async () => setSt(await api.disposal(eid)), [eid]);
  useEffect(() => {
    load().catch(setError);
  }, [load]);

  const act = async (fn: () => Promise<unknown>) => {
    setError(null);
    try {
      await fn();
      await load();
      onChange();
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

  if (!st) return null;
  return (
    <Card
      title="Close-out"
      subtitle="When the engagement ends, destroy what was collected about real people and give the client a sealed certificate that says so. The audit chain is kept and still verifies."
      actions={<Badge tone={TONE[st.state]}>{st.state.replace("_", " ")}</Badge>}
    >
      <div className="space-y-3 text-sm" data-testid="close-out">
        {st.state === "open" && (
          <p className="text-paper-300">
            Open. Closing it stops every operational action; disposal is due{" "}
            {isLead ? "a set number of days later" : "after close"}.
            {isLead && (
              <Button
                className="ml-3"
                variant="ghost"
                onClick={() => act(() => api.closeEngagement(eid))}
              >
                Close engagement
              </Button>
            )}
          </p>
        )}
        {st.closed_at && st.state !== "disposed" && (
          <p className="text-paper-300">
            Closed {fmtTime(st.closed_at)}. Disposal due {st.due_at ? fmtTime(st.due_at) : "—"}.
          </p>
        )}
        {st.state === "on_hold" && (
          <p className="text-brass-300">
            On legal hold: {st.legal_hold_reason}. Nothing is destroyed while the hold stands.
            {isLead && (
              <Button
                className="ml-3"
                variant="ghost"
                onClick={() => act(() => api.releaseLegalHold(eid))}
              >
                Release hold
              </Button>
            )}
          </p>
        )}
        {isLead && (st.state === "closed" || st.state === "due" || st.state === "open") && (
          <div className="flex flex-wrap items-end gap-3">
            <Field label="Legal hold reason">
              <input
                className={inputCls}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
            </Field>
            <Button
              variant="ghost"
              disabled={!reason.trim()}
              onClick={() => act(() => api.placeLegalHold(eid, reason))}
            >
              Place legal hold
            </Button>
          </div>
        )}
        {isLead && (st.state === "closed" || st.state === "due") && (
          <div className="flex flex-wrap items-end gap-3 border-t border-ink-700 pt-3">
            <Field label={`Type "${engagement.name}" to dispose now`}>
              <input
                className={inputCls}
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
              />
            </Field>
            <Button
              disabled={confirm !== engagement.name}
              onClick={() => act(() => api.dispose(eid, confirm, "client request"))}
            >
              Destroy personal data
            </Button>
          </div>
        )}
        {st.state === "disposed" && (
          <p className="flex flex-wrap items-center gap-3 text-paper-300">
            Personal data destroyed. Certificate SHA-256{" "}
            <code className="text-xs text-paper-400">{st.certificate_sha256?.slice(0, 16)}…</code>
            <Button variant="ghost" onClick={() => act(() => api.downloadDisposalCertificate(eid))}>
              Download certificate
            </Button>
          </p>
        )}
        <ErrorNote error={error} />
      </div>
    </Card>
  );
}
