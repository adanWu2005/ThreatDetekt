// Fails if any backend secret from the repo-root .env appears in the built web bundle (CLAUDE.md rule 8).
// Prints only variable NAMES, never values. Run after `npm run build`.
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

// DEMO_LOGIN_* is the deliberately public, read-only demo account shown on the sign-in page.
// TURNSTILE_SITE_KEY is Cloudflare's public widget key (the secret key never reaches the web build).
const PUBLIC = new Set([
  "SUPABASE_URL", "SUPABASE_ANON_KEY", "DEMO_LOGIN_EMAIL", "DEMO_LOGIN_PASSWORD",
  "DEMO_SIGNUP_ENABLED", "TURNSTILE_SITE_KEY",
]);
const root = resolve(import.meta.dirname, "../../..");
const dist = resolve(import.meta.dirname, "../dist");
if (!existsSync(dist)) {
  console.error("dist/ missing: run `npm run build` first");
  process.exit(2);
}

const secrets = new Map();
const envPath = join(root, ".env");
if (existsSync(envPath)) {
  for (const raw of readFileSync(envPath, "utf8").split(/\r?\n/)) {
    const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*)$/.exec(raw);
    if (!m || PUBLIC.has(m[1])) continue;
    const value = m[2].trim().replace(/^["']|["']$/g, "");
    if (value.length >= 12) secrets.set(m[1], value); // short values (ports, flags) are not secrets
  }
}

const files = [];
(function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    statSync(p).isDirectory() ? walk(p) : files.push(p);
  }
})(dist);

const leaked = new Set();
for (const f of files) {
  const text = readFileSync(f, "utf8");
  for (const [name, value] of secrets) if (text.includes(value)) leaked.add(name);
}
if (leaked.size > 0) {
  console.error(`LEAK: bundle contains the value of: ${[...leaked].join(", ")}`);
  process.exit(1);
}
console.log(`OK: checked ${secrets.size} backend secret value(s) against ${files.length} bundle file(s); none present.`);
