import { useState, type FormEvent } from "react";
import { Button, ErrorNote, Field, inputCls } from "../components/ui";
import { useSession } from "../session";

const DEMO = [
  { label: "Lead", email: "lead@jackal.local" },
  { label: "Operator", email: "operator@jackal.local" },
  { label: "Client observer", email: "observer@jackal.local" },
];

export default function Login() {
  const { login } = useSession();
  const [email, setEmail] = useState("lead@jackal.local");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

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
        <form onSubmit={submit} className="mt-8 space-y-4 rounded-lg border border-ink-700 bg-ink-900 p-6">
          <Field label="Email">
            <input className={inputCls} value={email} onChange={(e) => setEmail(e.target.value)} />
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
      </div>
    </main>
  );
}
