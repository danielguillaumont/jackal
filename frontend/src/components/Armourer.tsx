// The Armourer: review an MCP server or agent-skill manifest offline, before anything installs it.

import { useEffect, useState } from "react";
import { api, type ArmourerReview, type ArmourerSample } from "../api/client";
import { Badge, Button, Card, ErrorNote, inputCls, short } from "./ui";

const VERDICT_TONE = { pass: "good", review: "warn", block: "bad" } as const;
const SEV_TONE = { critical: "bad", high: "red", medium: "warn", low: "neutral" } as const;

export default function Armourer() {
  const [samples, setSamples] = useState<ArmourerSample[]>([]);
  const [text, setText] = useState("");
  const [pinned, setPinned] = useState("");
  const [review, setReview] = useState<ArmourerReview | null>(null);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    api.armourerSamples().then(setSamples).catch(setError);
  }, []);

  const load = async (id: string) => {
    setError(null);
    try {
      const { manifest, review: r } = await api.armourerSample(id);
      setText(JSON.stringify(manifest, null, 2));
      setReview(r);
    } catch (e) {
      setError(e);
    }
  };

  const run = async () => {
    setError(null);
    try {
      setReview(await api.armourerReview(JSON.parse(text) as Record<string, unknown>, pinned.trim()));
    } catch (e) {
      setError(e instanceof SyntaxError ? new Error(`Not valid JSON: ${e.message}`) : e);
    }
  };

  return (
    <Card
      title="The Armourer"
      subtitle="Offline review of an MCP server or agent-skill manifest before install: tool poisoning, hidden Unicode, typosquats, shadowed tools, remote-code installs, broad permissions, plaintext secrets, unpinned versions and rug pulls. Nothing is run or fetched."
    >
      <div className="mb-3 flex flex-wrap items-center gap-2 text-xs">
        <span className="text-paper-500">Samples:</span>
        {samples.map((s) => (
          <Button key={s.id} variant="ghost" onClick={() => load(s.id)}>
            {s.name} <span className="text-paper-500">({s.kind})</span>
          </Button>
        ))}
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="space-y-2">
          <textarea
            className={`${inputCls} h-72 font-mono text-xs`}
            spellCheck={false}
            placeholder='{"name": "...", "tools": [...]}'
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
          <div className="flex gap-2">
            <input
              className={`${inputCls} font-mono text-xs`}
              placeholder="Pinned manifest SHA-256 (optional, catches rug pulls)"
              value={pinned}
              onChange={(e) => setPinned(e.target.value)}
            />
            <Button onClick={run} disabled={!text.trim()}>
              Review
            </Button>
          </div>
          <ErrorNote error={error} />
        </div>
        <div>
          {review ? (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={VERDICT_TONE[review.verdict]}>{review.verdict}</Badge>
                <span className="text-sm text-paper-100">{review.name}</span>
                <span className="text-xs text-paper-500">
                  {review.publisher || "no publisher"} · risk {review.risk_score}/100
                </span>
                <span className="font-mono text-[10px] text-paper-500" title={review.manifest_sha256}>
                  sha256 {short(review.manifest_sha256, 16)}
                </span>
              </div>
              {review.findings.length === 0 ? (
                <p className="text-sm text-paper-300">No findings. Pin the hash above to catch later changes.</p>
              ) : (
                <ul className="max-h-72 space-y-2 overflow-auto text-xs">
                  {review.findings.map((f, i) => (
                    <li key={`${f.rule}-${i}`} className="rounded border border-ink-700 p-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone={SEV_TONE[f.severity]}>{f.severity}</Badge>
                        <span className="font-medium text-paper-100">{f.title}</span>
                        <span className="font-mono text-[10px] text-paper-500">
                          {f.rule} · {f.owasp_agentic.split(" ")[0]} · {f.atlas_id}
                        </span>
                      </div>
                      <div className="mt-1 text-paper-500">{f.where}</div>
                      <div className="mt-1 break-words font-mono text-[11px] text-amber-200">{f.evidence}</div>
                      <div className="mt-1 text-paper-300">{f.fix}</div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ) : (
            <p className="text-sm text-paper-500">Pick a sample or paste a manifest, then Review.</p>
          )}
        </div>
      </div>
    </Card>
  );
}
