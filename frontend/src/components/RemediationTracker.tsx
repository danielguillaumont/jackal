// Remediation tracker: every finding followed until evidence verifies the fix. The team sets
// owners and progress; only the client accepts a risk; only a re-check (a new Test Fire, a
// debrief) can mark a finding verified.
import { useCallback, useEffect, useState } from "react";
import { api, type RemediationItem, type RemediationTracker as Tracker } from "../api/client";
import { useSession } from "../session";
import { Badge, Button, Card, ErrorNote, Empty, fmtTime, inputCls } from "./ui";

const TONE: Record<RemediationItem["status"], "good" | "warn" | "bad" | "neutral"> = {
  open: "bad",
  in_progress: "warn",
  fixed: "warn",
  verified: "good",
  risk_accepted: "neutral",
};

export default function RemediationTracker({ eid, refresh }: { eid: number; refresh: number }) {
  const { user, canWrite } = useSession();
  const isClient = user?.role === "client_observer";
  const [tracker, setTracker] = useState<Tracker | null>(null);
  const [owners, setOwners] = useState<Record<number, string>>({});
  const [note, setNote] = useState("");
  const [error, setError] = useState<unknown>(null);

  const load = useCallback(async () => setTracker(await api.remediation(eid)), [eid]);
  useEffect(() => {
    load().catch(setError);
  }, [load, refresh]);

  const act = async (fn: () => Promise<unknown>) => {
    setError(null);
    try {
      await fn();
      await load();
    } catch (e) {
      setError(e);
    }
  };

  const accept = (item: RemediationItem) => {
    const reason = window.prompt("Why do you accept this risk?") ?? "";
    if (!reason.trim()) return;
    const until = new Date(Date.now() + 90 * 86_400_000).toISOString();
    void act(() =>
      api.updateRemediation(item.id, {
        status: "risk_accepted",
        accepted_reason: reason,
        accepted_until: until,
      }),
    );
  };

  return (
    <Card
      title="Remediation tracker"
      subtitle="Each finding until evidence shows it fixed. Saying it's fixed isn't enough: a later Test Fire or debrief verifies it, and reopens it if it comes back."
      actions={
        canWrite && (
          <Button
            variant="ghost"
            onClick={() =>
              act(async () => {
                const r = await api.remediationSync(eid);
                setNote(
                  r.transitions.length ? `${r.transitions.length} finding(s) moved.` : "No change.",
                );
              })
            }
          >
            Re-check now
          </Button>
        )
      }
    >
      {!tracker || tracker.items.length === 0 ? (
        <Empty>
          Nothing tracked yet. Findings are tracked from the first Test Fire or debrief.
        </Empty>
      ) : (
        <div className="space-y-2 text-sm" data-testid="remediation">
          <p className="text-paper-400">
            {tracker.open} open · {tracker.in_progress} in progress · {tracker.fixed} reported fixed
            · {tracker.verified} verified · {tracker.risk_accepted} risk accepted
          </p>
          {tracker.items.map((i) => (
            <div
              key={i.id}
              className="flex flex-wrap items-center gap-2 border-t border-ink-800 pt-2"
            >
              <Badge tone={TONE[i.status]}>{i.status.replace("_", " ")}</Badge>
              <span className="text-paper-100">{i.finding}</span>
              <span className="text-xs text-paper-500">{i.severity}</span>
              {i.owner && <span className="text-paper-400">owner {i.owner}</span>}
              {i.status === "verified" && (
                <span className="text-emerald-300">by {i.verified_by}</span>
              )}
              {i.status === "risk_accepted" && (
                <span className="text-paper-400">
                  {i.accepted_reason}
                  {i.accepted_until && ` (until ${fmtTime(i.accepted_until)})`}
                </span>
              )}
              {canWrite && i.status !== "verified" && i.status !== "risk_accepted" && (
                <span className="ml-auto flex items-center gap-1">
                  <input
                    className={`${inputCls} w-36`}
                    placeholder="owner"
                    value={owners[i.id] ?? i.owner}
                    onChange={(e) => setOwners({ ...owners, [i.id]: e.target.value })}
                  />
                  <Button
                    variant="ghost"
                    onClick={() =>
                      act(() =>
                        api.updateRemediation(i.id, {
                          owner: owners[i.id] ?? i.owner,
                          status: "in_progress",
                        }),
                      )
                    }
                  >
                    In progress
                  </Button>
                  <Button
                    variant="ghost"
                    onClick={() => act(() => api.updateRemediation(i.id, { status: "fixed" }))}
                  >
                    Fixed
                  </Button>
                </span>
              )}
              {isClient && i.status !== "verified" && (
                <span className="ml-auto">
                  {i.status === "risk_accepted" ? (
                    <Button
                      variant="ghost"
                      onClick={() => act(() => api.updateRemediation(i.id, { status: "open" }))}
                    >
                      Withdraw acceptance
                    </Button>
                  ) : (
                    <Button variant="ghost" onClick={() => accept(i)}>
                      Accept risk (90 days)
                    </Button>
                  )}
                </span>
              )}
            </div>
          ))}
        </div>
      )}
      {note && <p className="mt-2 text-sm text-paper-300">{note}</p>}
      <ErrorNote error={error} />
    </Card>
  );
}
