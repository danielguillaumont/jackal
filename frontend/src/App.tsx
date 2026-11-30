import type { ReactNode } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import Layout, { FLOW } from "./components/Layout";
import Approach from "./routes/Approach";
import Bianca from "./routes/Bianca";
import Debrief from "./routes/Debrief";
import KillChain from "./routes/KillChain";
import CommissionView from "./routes/Commission";
import Legend from "./routes/Legend";
import Norman from "./routes/Norman";
import Login from "./routes/Login";
import Mirage from "./routes/Mirage";
import Sniper from "./routes/Sniper";
import Placeholder from "./routes/Placeholder";
import { SessionProvider, useSession } from "./session";

const VIEWS: Record<string, ReactNode> = {
  "/commission": <CommissionView />,
  "/approach": <Approach />,
  "/sniper": <Sniper />,
  "/legend": <Legend />,
  "/norman": <Norman />,
  "/killchain": <KillChain />,
  "/mirage": <Mirage />,
  "/bianca": <Bianca />,
  "/debrief": <Debrief />,
};

function Gatekeeper() {
  const { user, ready } = useSession();
  if (!ready) return null;
  if (!user) return <Login />;
  return (
    <Routes>
      <Route element={<Layout />}>
        {FLOW.map((f) => (
          <Route key={f.path} path={f.path} element={VIEWS[f.path] ?? <Placeholder name={f.name} />} />
        ))}
        <Route path="*" element={<Navigate to="/commission" replace />} />
      </Route>
    </Routes>
  );
}

export default function App() {
  return (
    <SessionProvider>
      <Gatekeeper />
    </SessionProvider>
  );
}
