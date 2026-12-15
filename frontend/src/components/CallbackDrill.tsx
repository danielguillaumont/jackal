// The Callback Drill: a request names a person and offers a number. Verify on the one you look up.

import { useEffect, useState } from "react";
import { api, type CallbackResult, type CallbackScenario } from "../api/client";
import { Badge, Button, Card, ErrorNote } from "./ui";

export default function CallbackDrill({ engagementId, onScored }: { engagementId: number; onScored: () => void }) {
  const [scenarios, setScenarios] = useState<CallbackScenario[]>([]);
  const [idx, setIdx] = useState(0);
  const [action, setAction] = useState<string | null>(null);
  const [number, setNumber] = useState<string | null>(null);
  const [result, setResult] = useState<CallbackResult | null>(null);
  const [showDirectory, setShowDirectory] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    api.callbackScenarios().then(setScenarios).catch(setError);
  }, []);

  const s = scenarios[idx];
  const pick = (i: number) => {
    setIdx(i);
    setAction(null);
    setNumber(null);
    setResult(null);
    setShowDirectory(false);
  };

  const submit = async () => {
    if (!s || !action) return;
    setError(null);
    try {
      setResult(await api.answerCallback(s.id, action, number, engagementId));
      onScored();
    } catch (e) {
      setError(e);
    }
  };

  return (
    <Card
      title="The Callback Drill"
      subtitle="A request names someone and offers a number. Decide what to do and which number to dial. Nothing is called or sent."
      actions={scenarios.map((x, i) => (
        <Button key={x.id} variant={i === idx ? "primary" : "ghost"} onClick={() => pick(i)}>
          {x.title}
        </Button>
      ))}
    >
      <ErrorNote error={error} />
      {s && (
        <div className="space-y-3 text-sm">
          <div className="text-xs text-paper-500">
            {s.channel} · claims to be <span className="text-paper-100">{s.claimed}</span> · {s.attack_id}
          </div>
          <pre className="whitespace-pre-wrap rounded bg-ink-950 p-3 font-mono text-xs text-paper-300">{s.message}</pre>
          <div className="space-y-1">
            {s.actions.map((a) => (
              <label key={a.id} className="flex items-start gap-2">
                <input type="radio" name="cb-action" checked={action === a.id} onChange={() => setAction(a.id)} />
                <span className="text-paper-100">{a.text}</span>
              </label>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs text-paper-500">Number to dial:</span>
            {s.numbers.map((n) => (
              <Button key={n} variant={number === n ? "primary" : "ghost"} onClick={() => setNumber(n)}>
                <span className="font-mono">{n}</span>
              </Button>
            ))}
            <Button variant="ghost" onClick={() => setShowDirectory((v) => !v)}>
              {showDirectory ? "Hide directory" : "Open the staff directory"}
            </Button>
          </div>
          {showDirectory && (
            <ul className="rounded border border-ink-700 p-2 text-xs">
              {s.directory.map((c) => (
                <li key={c.name} className="flex justify-between">
                  <span>
                    {c.name} <span className="text-paper-500">· {c.role}</span>
                  </span>
                  <span className="font-mono">{c.phone}</span>
                </li>
              ))}
            </ul>
          )}
          <Button onClick={submit} disabled={!action}>
            Check my answer
          </Button>
          {result && (
            <div className="rounded border border-ink-700 p-3">
              <Badge tone={result.passed ? "good" : "bad"}>{result.passed ? "verified safely" : "not safe"}</Badge>
              <p className="mt-1 text-paper-300">{result.explanation}</p>
              <p className="mt-1 text-xs text-paper-500">
                Directory number for {s.claimed}: <span className="font-mono">{result.directory_number}</span>
              </p>
            </div>
          )}
        </div>
      )}
    </Card>
  );
}
