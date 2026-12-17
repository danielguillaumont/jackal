// Automation tokens: scoped, expiring credentials for a CI job or a SIEM, bound to this
// engagement. The token is shown once; Jackal keeps only a hash.
import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type ApiToken, type TokenScope } from "../api/client";
import { useSession } from "../session";
import { Badge, Button, Card, ErrorNote, Field, fmtTime, inputCls } from "./ui";

export default function ApiTokens({ eid }: { eid: number }) {
  const { user } = useSession();
  const [tokens, setTokens] = useState<ApiToken[]>([]);
  const [scopes, setScopes] = useState<TokenScope[]>([]);
  const [name, setName] = useState("weekly test fire");
  const [chosen, setChosen] = useState<string[]>(["testfire:write", "testfire:read"]);
  const [ttl, setTtl] = useState(30);
  const [fresh, setFresh] = useState<ApiToken | null>(null);
  const [error, setError] = useState<unknown>(null);

  const load = useCallback(async () => {
    setTokens(await api.apiTokens());
    setScopes(await api.tokenScopes());
  }, []);
  useEffect(() => {
    load().catch(setError);
  }, [load]);

  const create = async () => {
    setError(null);
    setFresh(null);
    try {
      const made = await api.createApiToken({ name, scopes: chosen, ttl_days: ttl, engagement_id: eid });
      setFresh(made);
      await load();
    } catch (e) {
      if (e instanceof ApiError && (e.detail as { reason?: string })?.reason === "step_up_required") {
        setError(new Error("Creating a token needs a recent sign-in. Sign out and in again, then retry."));
        return;
      }
      setError(e);
    }
  };

  const revoke = async (id: number) => {
    setError(null);
    try {
      await api.revokeApiToken(id);
      await load();
    } catch (e) {
      setError(e);
    }
  };

  const mine = tokens.filter((t) => t.engagement_id === eid || t.engagement_id === null);
  return (
    <Card
      title="Automation tokens"
      subtitle="Scoped, expiring credentials for CI and SIEM jobs, bound to this engagement. They can upload and read evidence; they can never act on a target."
    >
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Name">
          <input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Expires in (days)">
          <input
            className={`${inputCls} w-24`}
            type="number"
            min={1}
            max={90}
            value={ttl}
            onChange={(e) => setTtl(Number(e.target.value))}
          />
        </Field>
        <Button onClick={create} disabled={!name || chosen.length === 0}>
          Create token
        </Button>
      </div>
      <div className="mt-3 flex flex-wrap gap-3 text-sm">
        {scopes.map((s) => (
          <label key={s.name} className={`flex items-center gap-1 ${s.available_to_you ? "" : "opacity-40"}`} title={s.description}>
            <input
              type="checkbox"
              disabled={!s.available_to_you}
              checked={chosen.includes(s.name)}
              onChange={(e) =>
                setChosen(e.target.checked ? [...chosen, s.name] : chosen.filter((x) => x !== s.name))
              }
            />
            <code>{s.name}</code>
          </label>
        ))}
      </div>
      <ErrorNote error={error} />
      {fresh?.token && (
        <div className="mt-4 rounded border border-brass-700 bg-ink-950 p-3 text-sm">
          <p className="text-brass-300">Copy this token now. It will not be shown again.</p>
          <code className="mt-2 block break-all text-paper-100" data-testid="new-token">
            {fresh.token}
          </code>
        </div>
      )}
      <table className="mt-4 w-full text-left text-sm">
        <thead className="text-xs uppercase text-paper-500">
          <tr>
            <th className="py-1">Token</th>
            <th>Scopes</th>
            <th>Expires</th>
            <th>Last used</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {mine.map((t) => (
            <tr key={t.id} className="border-t border-ink-700">
              <td className="py-1">
                {t.name} <code className="text-paper-500">{t.prefix}</code>
                {t.owner_id !== user?.id && <span className="text-paper-500"> (another operator)</span>}
              </td>
              <td className="text-xs">{t.scopes.join(", ")}</td>
              <td>{fmtTime(t.expires_at)}</td>
              <td>{t.last_used_at ? fmtTime(t.last_used_at) : "never"}</td>
              <td className="text-right">
                {t.revoked_at ? (
                  <Badge tone="bad">revoked</Badge>
                ) : (
                  <Button variant="ghost" onClick={() => revoke(t.id)}>
                    Revoke
                  </Button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  );
}
