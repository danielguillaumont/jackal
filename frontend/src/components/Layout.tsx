// App shell: the demo flow as a straight line down the sidebar, engagement + commission status up top.

import { NavLink, Outlet } from "react-router-dom";
import { useSession } from "../session";
import { Badge } from "./ui";

export const FLOW = [
  { path: "/commission", step: 1, name: "Commission", blurb: "Authorization & audit" },
  { path: "/approach", step: 2, name: "The Approach", blurb: "Recon / OSINT" },
  { path: "/sniper", step: 3, name: "The Sniper", blurb: "Single-target precision" },
  { path: "/legend", step: 4, name: "The Legend", blurb: "Persona lifecycle" },
  { path: "/norman", step: 5, name: "Norman", blurb: "Campaign & simulation" },
  { path: "/killchain", step: 6, name: "Kill Chain", blurb: "Identity attacks (emulated)" },
  { path: "/mirage", step: 7, name: "Mirage", blurb: "AI-agent red team" },
  { path: "/bianca", step: 8, name: "Bianca", blurb: "Purple mirror" },
  { path: "/debrief", step: 9, name: "The Debrief", blurb: "Client report" },
] as const;

function CommissionStatus() {
  const { commission } = useSession();
  if (!commission) return <Badge tone="bad">No active commission</Badge>;
  if (commission.kill_switch_engaged) return <Badge tone="bad">Kill switch engaged</Badge>;
  const now = Date.now();
  const inWindow =
    new Date(commission.valid_from).getTime() <= now && now <= new Date(commission.valid_to).getTime();
  if (!inWindow) return <Badge tone="warn">Outside window</Badge>;
  return <Badge tone="good">Commissioned · #{commission.id}</Badge>;
}

export default function Layout() {
  const { user, logout, engagements, engagement, selectEngagement } = useSession();
  return (
    <div className="flex min-h-screen">
      <aside className="flex w-64 shrink-0 flex-col border-r border-ink-700 bg-ink-900">
        <div className="px-5 py-5">
          <div className="font-display text-3xl tracking-wide text-brass-500">Jackal</div>
          <div className="mt-1 text-[11px] uppercase tracking-[0.2em] text-paper-500">
            Authorized engagements only
          </div>
        </div>
        <nav className="flex-1 space-y-1 px-3">
          {FLOW.map((f) => (
            <NavLink
              key={f.path}
              to={f.path}
              className={({ isActive }) =>
                `group flex items-start gap-3 rounded px-3 py-2 transition ${
                  isActive ? "bg-ink-700 text-paper-100" : "text-paper-300 hover:bg-ink-800"
                }`
              }
            >
              <span className="mt-0.5 font-mono text-xs text-brass-500">{f.step}</span>
              <span>
                <span className="block text-sm">{f.name}</span>
                <span className="block text-[11px] text-paper-500">{f.blurb}</span>
              </span>
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-ink-700 px-5 py-4 text-xs text-paper-500">
          No credential capture · No real-person cloning · Fictional personas · Bundled AI target only
        </div>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex flex-wrap items-center gap-4 border-b border-ink-700 bg-ink-900/60 px-6 py-3">
          <select
            aria-label="Engagement"
            className="rounded border border-ink-600 bg-ink-950 px-2 py-1 text-sm"
            value={engagement?.id ?? ""}
            onChange={(e) => selectEngagement(Number(e.target.value))}
          >
            {engagements.length === 0 && <option value="">No engagements</option>}
            {engagements.map((e) => (
              <option key={e.id} value={e.id}>
                {e.name} — {e.client_name}
              </option>
            ))}
          </select>
          <CommissionStatus />
          <div className="ml-auto flex items-center gap-3 text-sm">
            <span className="text-paper-300">{user?.display_name || user?.email}</span>
            <Badge tone="brass">{user?.role}</Badge>
            <button className="text-paper-500 hover:text-paper-100" onClick={logout}>
              Sign out
            </button>
          </div>
        </header>
        <main className="flex-1 overflow-x-hidden p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
