/// <reference types="vite/client" />

// Injected at build time from vite.config.ts. Both are public Supabase values by design.
declare const __SUPABASE_URL__: string;
declare const __SUPABASE_ANON_KEY__: string;
// Optional public read-only demo login (empty strings when not configured).
declare const __DEMO_EMAIL__: string;
declare const __DEMO_PASSWORD__: string;
// "Generate a demo login" button on/off, and Cloudflare Turnstile's public site key ("" = no widget).
declare const __DEMO_GENERATE__: boolean;
declare const __TURNSTILE_SITE_KEY__: string;
