import { Navigate, Route, Routes } from "react-router-dom";
import Layout, { FLOW } from "./components/Layout";
import CommissionView from "./routes/Commission";
import Login from "./routes/Login";
import Placeholder from "./routes/Placeholder";
import { SessionProvider, useSession } from "./session";

function Gatekeeper() {
  const { user, ready } = useSession();
  if (!ready) return null;
  if (!user) return <Login />;
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/commission" element={<CommissionView />} />
        {FLOW.filter((f) => f.path !== "/commission").map((f) => (
          <Route key={f.path} path={f.path} element={<Placeholder name={f.name} />} />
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
