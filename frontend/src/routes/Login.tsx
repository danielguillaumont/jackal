import { useEffect, useState, type FormEvent } from "react";
import { api, type AuthConfig } from "../api/client";
import { Button, ErrorNote, Field, inputCls } from "../components/ui";
import { useSession } from "../session";
import { finishSso, startSso } from "../sso";

const DEMO = [
  { label: "Lead", email: "lead@jackal.local" },
  { label: "Operator", email: "operator@jackal.local" },
  { label: "Client observer", email: "observer@jackal.local" },
];

export default function Login() {
  const { login, loginSso } = useSession();
  const [config, setConfig] = useState<AuthConfig | null>(null);
  const [email, setEmail] = useState("lead@jackal.local");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  // Learn which sign-in methods this deployment offers, and finish an SSO round trip if the IdP
  // just redirected back here with a code.
  useEffect(() => {
    let cancelled = false;
    api
      .authConfig()
      .then(async (cfg) => {
        if (cancelled) return;
        setConfig(cfg);
        if (!cfg.sso) return;
        setBusy(true);
        try {
          const done = await finishSso(cfg.sso);
          if (done) await loginSso(done.idToken, done.nonce);
        } finally {
          if (!cancelled) setBusy(false);
        }
      })
      .catch((err) => {
        if (!cancelled) setError(err);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const sso = config?.sso ?? null;
  const localLogin = config?.local_login ?? true;

  // Operator login to Jackal itself. This is the platform's own auth, not part of any simulation.
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await login(email, password);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="flex min-h-screen items-center justify-center px-4">
      <div className="w-full max-w-sm">
        <h1 className="font-display text-5xl tracking-wide text-brass-500">Jackal</h1>
        <p className="mt-2 text-sm text-paper-300">Nothing runs without a signed commission.</p>
        {sso && (
          <div className="mt-8 rounded-lg border border-ink-700 bg-ink-900 p-6">
            <Button type="button" disabled={busy} className="w-full" onClick={() => startSso(sso)}>
              {sso.label}
            </Button>
            <p className="mt-3 text-xs text-paper-500">
              Signs in through your identity provider, with its MFA. Jackal never sees your IdP
              password.
            </p>
            {!localLogin && <ErrorNote error={error} />}
          </div>
        )}
        {localLogin && (
          <form
            onSubmit={submit}
            className="mt-8 space-y-4 rounded-lg border border-ink-700 bg-ink-900 p-6"
          >
            <Field label="Email">
              <input
                className={inputCls}
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </Field>
            <Field label="Password">
              <input
                className={inputCls}
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </Field>
            <ErrorNote error={error} />
            <Button type="submit" disabled={busy} className="w-full">
              Sign in
            </Button>
            <div className="border-t border-ink-700 pt-3 text-xs text-paper-500">
              Demo accounts (password <code className="text-paper-300">jackal-demo</code>):
              <div className="mt-2 flex flex-wrap gap-2">
                {DEMO.map((d) => (
                  <button
                    key={d.email}
                    type="button"
                    className="rounded border border-ink-600 px-2 py-0.5 hover:bg-ink-800"
                    onClick={() => {
                      setEmail(d.email);
                      setPassword("jackal-demo");
                    }}
                  >
                    {d.label}
                  </button>
                ))}
              </div>
            </div>
          </form>
        )}
      </div>
    </main>
  );
}
