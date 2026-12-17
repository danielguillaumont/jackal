// Session context: the signed-in user and the engagement currently being worked.

import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { api, type Commission, type Engagement, type User } from "./api/client";

interface SessionState {
  user: User | null;
  ready: boolean;
  login: (email: string, password: string) => Promise<void>;
  adoptSession: (res: { user: User }) => void;
  logout: () => void;
  engagements: Engagement[];
  engagement: Engagement | null;
  selectEngagement: (id: number) => void;
  refreshEngagements: () => Promise<void>;
  /** The engagement's active commission, if any — drives the status badge in the header. */
  commission: Commission | null;
  refreshCommission: () => Promise<void>;
  canWrite: boolean;
  isLead: boolean;
}

const Ctx = createContext<SessionState | null>(null);
const ENGAGEMENT_KEY = "jackal.engagement";

function readStoredEngagement(): number | null {
  try {
    const v = localStorage.getItem(ENGAGEMENT_KEY);
    return v ? Number(v) : null;
  } catch {
    return null;
  }
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(false);
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementId, setEngagementId] = useState<number | null>(readStoredEngagement());
  const [commission, setCommission] = useState<Commission | null>(null);

  useEffect(() => {
    // The session cookie is HttpOnly, so ask the server whether we have one.
    api
      .me()
      .then(setUser)
      .catch(() => setUser(null))
      .finally(() => setReady(true));
  }, []);

  useEffect(() => {
    const onLogout = () => setUser(null);
    window.addEventListener("jackal:logout", onLogout);
    return () => window.removeEventListener("jackal:logout", onLogout);
  }, []);

  const refreshEngagements = useCallback(async () => {
    const list = await api.engagements();
    setEngagements(list);
    setEngagementId((cur) => (cur && list.some((e) => e.id === cur) ? cur : (list[0]?.id ?? null)));
  }, []);

  useEffect(() => {
    if (user) refreshEngagements().catch(() => undefined);
  }, [user, refreshEngagements]);

  const refreshCommission = useCallback(async () => {
    if (!engagementId) {
      setCommission(null);
      return;
    }
    const list = await api.commissions(engagementId);
    setCommission(list.filter((c) => c.status === "active").at(-1) ?? null);
  }, [engagementId]);

  useEffect(() => {
    if (user) refreshCommission().catch(() => undefined);
  }, [user, refreshCommission]);

  const login = async (email: string, password: string) => {
    const res = await api.login(email, password);
    setUser(res.user);
  };

  // Single sign-on finishes outside this provider (see sso.ts) and hands the session over.
  const adoptSession = (res: { user: User }) => {
    setUser(res.user);
  };

  // Server-side logout: revokes every token for the user and clears the cookies.
  const logout = () => {
    api
      .logout()
      .catch(() => undefined)
      .finally(() => setUser(null));
  };

  const selectEngagement = (id: number) => {
    setEngagementId(id);
    try {
      localStorage.setItem(ENGAGEMENT_KEY, String(id));
    } catch {
      /* ignore */
    }
  };

  const engagement = engagements.find((e) => e.id === engagementId) ?? null;
  const value: SessionState = {
    user,
    ready,
    login,
    adoptSession,
    logout,
    engagements,
    engagement,
    selectEngagement,
    refreshEngagements,
    commission,
    refreshCommission,
    canWrite: user?.role === "operator" || user?.role === "lead",
    isLead: user?.role === "lead",
  };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSession(): SessionState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useSession outside SessionProvider");
  return v;
}
