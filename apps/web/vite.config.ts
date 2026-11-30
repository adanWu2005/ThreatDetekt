import { existsSync } from "node:fs";
import { resolve } from "node:path";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";

/**
 * Only two values from the repo-root .env ever reach the browser bundle, and both are public by
 * design: the Supabase project URL and the anon key. Everything else (service-role key, LLM and
 * OSINT keys, webhook secrets) is never read here. Missing values fail the build loudly.
 */
function publicSupabaseConfig(mode: string): { url: string; anonKey: string } {
  const rootDir = resolve(__dirname, "../..");
  const fromFile = existsSync(resolve(rootDir, ".env")) ? loadEnv(mode, rootDir, "") : {};
  const pick = (name: string): string => (process.env[name] ?? fromFile[name] ?? "").trim();
  const rawUrl = pick("SUPABASE_URL");
  const anonKey = pick("SUPABASE_ANON_KEY");
  const missing = [rawUrl ? "" : "SUPABASE_URL", anonKey ? "" : "SUPABASE_ANON_KEY"].filter(Boolean);
  if (missing.length > 0 && mode !== "test") {
    throw new Error(`apps/web: ${missing.join(", ")} not set (repo-root .env or build environment)`);
  }
  let url = rawUrl;
  try {
    url = new URL(rawUrl).origin; // a pasted ".../rest/v1/" URL still means the project origin
  } catch {
    /* validated above; the empty value only happens in test mode */
  }
  return { url, anonKey };
}

/**
 * Optional public demo login (a SECURITY_AUDITOR, i.e. read-only, account) shown on the sign-in page so
 * visitors can look around. It is public on purpose: never put a privileged account here. Both values or
 * neither; when absent the sign-in page shows no demo box.
 */
function publicDemoLogin(mode: string): {
  email: string;
  password: string;
  generate: boolean;
  turnstileSiteKey: string;
} {
  const rootDir = resolve(__dirname, "../..");
  const fromFile = existsSync(resolve(rootDir, ".env")) ? loadEnv(mode, rootDir, "") : {};
  const pick = (name: string): string => (process.env[name] ?? fromFile[name] ?? "").trim();
  const email = pick("DEMO_LOGIN_EMAIL");
  const password = pick("DEMO_LOGIN_PASSWORD");
  if (Boolean(email) !== Boolean(password)) {
    throw new Error("apps/web: set both DEMO_LOGIN_EMAIL and DEMO_LOGIN_PASSWORD, or neither");
  }
  // DEMO_SIGNUP_ENABLED turns on the "Generate a demo login" button (the API must enable it too).
  // TURNSTILE_SITE_KEY is Cloudflare's public widget key; its secret stays in the API's environment.
  const generate = pick("DEMO_SIGNUP_ENABLED").toLowerCase() === "true";
  return { email, password, generate, turnstileSiteKey: pick("TURNSTILE_SITE_KEY") };
}

export default defineConfig(({ mode }) => {
  const supabase = publicSupabaseConfig(mode);
  const demo = publicDemoLogin(mode);
  const apiTarget = process.env.API_PROXY_TARGET ?? "http://127.0.0.1:8000";
  return {
    plugins: [react()],
    define: {
      __SUPABASE_URL__: JSON.stringify(supabase.url),
      __SUPABASE_ANON_KEY__: JSON.stringify(supabase.anonKey),
      __DEMO_EMAIL__: JSON.stringify(demo.email),
      __DEMO_PASSWORD__: JSON.stringify(demo.password),
      __DEMO_GENERATE__: JSON.stringify(demo.generate),
      __TURNSTILE_SITE_KEY__: JSON.stringify(demo.turnstileSiteKey),
    },
    server: {
      port: 5173,
      proxy: { "/api": { target: apiTarget, changeOrigin: false } },
    },
    // Fonts must stay same-origin files: the content security policy does not allow data: fonts.
    build: { sourcemap: false, assetsInlineLimit: 0 },
  };
});
