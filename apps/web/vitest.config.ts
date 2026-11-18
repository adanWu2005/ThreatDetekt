import { defineConfig } from "vitest/config";

export default defineConfig({
  define: {
    __SUPABASE_URL__: JSON.stringify(""),
    __SUPABASE_ANON_KEY__: JSON.stringify(""),
    __DEMO_EMAIL__: JSON.stringify(""),
    __DEMO_PASSWORD__: JSON.stringify(""),
    __DEMO_GENERATE__: JSON.stringify(false),
    __TURNSTILE_SITE_KEY__: JSON.stringify(""),
  },
  test: { environment: "jsdom", include: ["src/**/*.test.{ts,tsx}"] },
});
