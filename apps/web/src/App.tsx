import { useEffect, useState } from "react";
import { AuthProvider, useAuth } from "./auth/AuthProvider";
import { Login } from "./auth/Login";
import { RoleBadge } from "./components/Badges";
import { Brand } from "./components/Brand";
import { Footer } from "./components/Footer";
import { Dashboard } from "./pages/Dashboard";
import { IncidentView } from "./pages/IncidentView";
import { supabaseConfigured } from "./lib/supabase";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

type Route = { name: "dashboard" } | { name: "incident"; id: string; autoInvestigate: boolean } | { name: "invalid" };

export function parseRoute(hash: string): Route {
  const [path = "", query = ""] = hash.replace(/^#/, "").split("?");
  if (path === "" || path === "/") return { name: "dashboard" };
  const m = /^\/incident\/([^/]+)$/.exec(path);
  if (m && m[1] !== undefined && UUID.test(m[1])) {
    return { name: "incident", id: m[1].toLowerCase(), autoInvestigate: new URLSearchParams(query).get("investigate") === "1" };
  }
  return { name: "invalid" };
}

function useRoute(): Route {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.hash));
  useEffect(() => {
    const on = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return route;
}

function Shell() {
  const { state, signOut } = useAuth();
  const route = useRoute();

  if (state.phase === "loading") return <div className="p-8 text-slate-400">Loading…</div>;
  if (state.phase === "signed_out") return <Login />;
  if (state.phase === "not_member") {
    return (
      <main className="mx-auto max-w-lg p-8">
        <h1 className="text-lg font-semibold text-slate-200">No access yet</h1>
        <p className="mt-2 text-sm text-slate-400">
          <span className="font-mono">{state.email}</span> is signed in, but this account hasn't been granted access to ThreatDetekt. Ask an administrator to add you.
        </p>
        <button type="button" onClick={() => void signOut()} className="btn mt-6">Sign out</button>
      </main>
    );
  }
  if (state.phase === "error") {
    return (
      <main className="mx-auto max-w-lg p-8">
        <h1 className="text-lg font-semibold text-slate-200">We can't reach the service right now</h1>
        <p role="alert" className="mt-2 text-sm text-sev-critical">{state.message}</p>
        <p className="mt-2 text-sm text-slate-400">Please try again in a moment. If this keeps happening, contact your administrator.</p>
        <button type="button" onClick={() => void signOut()} className="btn mt-6">Sign out</button>
      </main>
    );
  }

  return (
    <div className="flex min-h-screen flex-col">
      <header className="sticky top-0 z-10 border-b border-white/[0.06] bg-ink-950/85 backdrop-blur">
        <div className="mx-auto flex max-w-[1400px] items-center gap-8 px-8 py-4">
          <a href="#/" aria-label="ThreatDetekt home"><Brand /></a>
          <nav aria-label="Primary" className="flex items-center gap-6 text-sm">
            <a href="#/" aria-current={route.name === "dashboard" ? "page" : undefined}
               className={`transition hover:text-accent-300 ${route.name === "dashboard" ? "text-slate-200" : "text-slate-400"}`}>Dashboard</a>
            {route.name === "incident" && <span aria-current="page" className="text-slate-200">Incident</span>}
          </nav>
          <div className="ml-auto flex items-center gap-4 text-xs">
            <span className="hidden text-slate-400 sm:inline">{state.me.email}</span>
            <RoleBadge role={state.me.role} />
            <button type="button" onClick={() => void signOut()} className="btn !px-3 !py-1.5">Sign out</button>
          </div>
        </div>
      </header>
      <main className="mx-auto w-full max-w-[1400px] flex-1 px-8 py-10">
        {route.name === "dashboard" && <Dashboard />}
        {route.name === "incident" && <IncidentView key={route.id} incidentId={route.id} autoInvestigate={route.autoInvestigate} />}
        {route.name === "invalid" && (
          <p className="text-slate-400">Unknown page. <a href="#/" className="link">Back to the dashboard</a></p>
        )}
      </main>
      <Footer />
    </div>
  );
}

export function App() {
  if (!supabaseConfigured) {
    return (
      <main className="mx-auto max-w-lg p-8">
        <h1 className="text-lg font-semibold text-slate-200">ThreatDetekt is unavailable</h1>
        <p role="alert" className="mt-2 text-sm text-sev-critical">
          This deployment is missing required configuration. Please contact your administrator.
        </p>
      </main>
    );
  }
  return (
    <AuthProvider>
      <Shell />
    </AuthProvider>
  );
}
