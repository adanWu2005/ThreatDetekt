import type { Session } from "@supabase/supabase-js";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, ApiError } from "../lib/api";
import { requireSupabase } from "../lib/supabase";
import type { Me } from "../lib/types";

type AuthState =
  | { phase: "loading" }
  | { phase: "signed_out" }
  | { phase: "not_member"; email: string }
  | { phase: "error"; message: string }
  | { phase: "ready"; me: Me };

interface AuthContextValue {
  state: AuthState;
  signIn: (email: string, password: string) => Promise<string | null>;
  signOut: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>({ phase: "loading" });

  const resolve = useCallback(async (session: Session | null) => {
    if (!session) {
      setState({ phase: "signed_out" });
      return;
    }
    try {
      setState({ phase: "ready", me: await api.me() }); // the API, not the browser, decides the role
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) setState({ phase: "not_member", email: session.user.email ?? "" });
      else if (e instanceof ApiError && e.status === 401) setState({ phase: "signed_out" });
      else setState({ phase: "error", message: e instanceof Error ? e.message : String(e) });
    }
  }, []);

  useEffect(() => {
    const supabase = requireSupabase();
    void supabase.auth.getSession().then(({ data }) => resolve(data.session));
    const { data } = supabase.auth.onAuthStateChange((event, session) => {
      if (event === "SIGNED_IN" || event === "SIGNED_OUT") void resolve(session);
    });
    return () => data.subscription.unsubscribe();
  }, [resolve]);

  const signIn = useCallback(async (email: string, password: string): Promise<string | null> => {
    const { error } = await requireSupabase().auth.signInWithPassword({ email, password });
    if (!error) return null;
    return /invalid login credentials/i.test(error.message) ? "Incorrect email or password." : error.message;
  }, []);

  const signOut = useCallback(async () => {
    await requireSupabase().auth.signOut();
  }, []);

  const value = useMemo(() => ({ state, signIn, signOut }), [state, signIn, signOut]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (ctx === null) throw new Error("useAuth outside AuthProvider");
  return ctx;
}

/** Only for components rendered after sign-in. */
export function useMe(): Me {
  const { state } = useAuth();
  if (state.phase !== "ready") throw new Error("useMe before sign-in completed");
  return state.me;
}

export const canAct = (role: Me["role"]): boolean => role === "SOC_ADMIN" || role === "INCIDENT_RESPONDER";
