// Boardroom tabletop: the board rehearses an incident against this engagement's own numbers.

import { useEffect, useState } from "react";
import { api, type TabletopScenario, type TabletopSession } from "../api/client";
import { Badge, Button, Card, ErrorNote } from "./ui";

const SCORE_TONE = ["bad", "warn", "good"] as const;

export default function WinthropRoom({ engagementId, onChange }: { engagementId: number; onChange: () => void }) {
  const [scenarios, setScenarios] = useState<TabletopScenario[]>([]);
  const [chosen, setChosen] = useState<string | null>(null);
  const [s, setS] = useState<TabletopSession | null>(null);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    api
      .tabletopScenarios()
      .then((list) => {
        setScenarios(list);
        setChosen((c) => c ?? list[0]?.id ?? null);
      })
      .catch(setError);
  }, []);

  const run = async (fn: () => Promise<TabletopSession>) => {
    setError(null);
    try {
      setS(await fn());
      onChange();
    } catch (e) {
      setError(e);
    }
  };

  const scenario = scenarios.find((x) => x.id === chosen) ?? scenarios[0];
  return (
    <Card
      title="Boardroom tabletop"
      subtitle="A board tabletop played against this engagement's own results. Each decision is scored 0–2 and shows what follows from it."
      actions={
        scenario && (
          <Button variant="ghost" onClick={() => run(() => api.startTabletop(engagementId, scenario.id))}>
            {s ? "Start again" : "Convene the board"}
          </Button>
        )
      }
    >
      <ErrorNote error={error} />
      {!s && scenarios.length > 1 && (
        <div className="mb-3 flex flex-wrap gap-2">
          {scenarios.map((x) => (
            <button
              key={x.id}
              onClick={() => setChosen(x.id)}
              className={`rounded border px-2.5 py-1 text-xs ${
                x.id === scenario?.id
                  ? "border-brass-400 text-paper-100"
                  : "border-ink-600 text-paper-400 hover:border-brass-400/60"
              }`}
            >
              {x.title}
            </button>
          ))}
        </div>
      )}
      {!s && scenario && <p className="text-sm text-paper-300">{scenario.summary}</p>}
      {s && (
        <div className="space-y-4">
          {s.answers.map((a) => (
            <div key={a.inject_id} className="rounded border border-ink-700 p-3 text-sm">
              <div className="flex items-center gap-2">
                <Badge tone={SCORE_TONE[a.score]}>{a.score}/2</Badge>
                <span className="text-paper-100">{a.text}</span>
              </div>
              <p className="mt-1 text-xs text-paper-300">{a.consequence}</p>
              {a.score < 2 && <p className="mt-1 text-xs text-paper-500">Stronger answer: {a.best}</p>}
            </div>
          ))}
          {s.next ? (
            <div className="rounded-lg border border-brass-400/60 p-4">
              <div className="font-mono text-xs text-brass-400">{s.next.clock}</div>
              <p className="mt-1 text-sm text-paper-300">{s.next.narrative}</p>
              <p className="mt-2 font-medium text-paper-100">{s.next.question}</p>
              <div className="mt-2 space-y-2">
                {s.next.options.map((o) => (
                  <button
                    key={o.id}
                    className="block w-full rounded border border-ink-600 px-3 py-2 text-left text-sm text-paper-100 hover:border-brass-400"
                    onClick={() => run(() => api.answerTabletop(s.id, s.next!.id, o.id))}
                  >
                    {o.text}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <p className="font-display text-2xl text-paper-100">
              Board score {s.score} / {s.max_score}
            </p>
          )}
        </div>
      )}
    </Card>
  );
}
