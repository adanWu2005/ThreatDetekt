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
    <div className="min-h-screen lg:grid lg:grid-cols-[232px_minmax(0,1fr)]">
      {/* A button, not an #anchor: the URL hash is the router. */}
      <button type="button" onClick={() => document.getElementById("content")?.focus()}
        className="sr-only rounded-lg bg-accent-400 text-sm text-ink-950 focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-30 focus:px-4 focus:py-3">
        Skip to content
      </button>

      {/* A side rail on wide screens; a wrapping top bar below that, so nothing can run off a phone. */}
      <header className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-white/[0.09] bg-ink-900 px-4 py-3 sm:px-6 lg:sticky lg:top-0 lg:h-screen lg:flex-col lg:flex-nowrap lg:items-stretch lg:gap-6 lg:border-b-0 lg:border-r lg:px-4 lg:py-6">
        <a href="#/" aria-label="ThreatDetekt home" className="flex min-h-[44px] items-center lg:px-3"><Brand /></a>
        <nav aria-label="Primary" className="order-3 flex w-full gap-1 lg:order-none lg:flex-col">
          <a href="#/" aria-current={route.name === "dashboard" ? "page" : undefined} className="nav-item">Dashboard</a>
          {route.name === "incident" && (
            <a href={`#/incident/${route.id}`} aria-current="page" className="nav-item">Incident</a>
          )}
        </nav>
        <div className="ml-auto flex min-w-0 items-center gap-3 lg:ml-0 lg:mt-auto lg:flex-col lg:items-stretch lg:border-t lg:border-white/[0.09] lg:px-3 lg:pt-4">
          <span className="hidden truncate text-xs text-slate-400 sm:block" title={state.me.email}>{state.me.email}</span>
          <span><RoleBadge role={state.me.role} /></span>
          <button type="button" onClick={() => void signOut()} className="btn shrink-0">Sign out</button>
        </div>
      </header>

      <div className="flex min-w-0 flex-col lg:min-h-screen">
        <main id="content" tabIndex={-1} className="w-full max-w-[1480px] flex-1 px-4 py-6 outline-none sm:px-6 lg:px-8 lg:py-8">
          {route.name === "dashboard" && <Dashboard />}
          {route.name === "incident" && <IncidentView key={route.id} incidentId={route.id} autoInvestigate={route.autoInvestigate} />}
          {route.name === "invalid" && (
            <p className="text-slate-400">Unknown page. <a href="#/" className="link">Back to the dashboard</a></p>
          )}
        </main>
        <Footer />
      </div>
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
