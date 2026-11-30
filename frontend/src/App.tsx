import { useEffect, useState } from "react";
import { getHealth } from "./api/client";

export default function App() {
  const [status, setStatus] = useState<string>("checking…");

  useEffect(() => {
    getHealth()
      .then((h) => setStatus(h.status))
      .catch(() => setStatus("unreachable"));
  }, []);

  return (
    <main className="min-h-screen flex flex-col items-center justify-center gap-4">
      <h1 className="font-display text-5xl tracking-wide text-brass-500">Jackal</h1>
      <p className="text-paper-300">Nothing runs without a signed commission.</p>
      <p className="font-mono text-sm text-paper-500">API: {status}</p>
    </main>
  );
}
