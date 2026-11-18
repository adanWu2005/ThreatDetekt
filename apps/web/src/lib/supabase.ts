import { createClient, type SupabaseClient } from "@supabase/supabase-js";

/**
 * Browser-side Supabase client. Uses ONLY the project URL and the public anon key (injected by
 * vite.config.ts). The service-role key never reaches this bundle.
 */
export const supabaseConfigured = Boolean(__SUPABASE_URL__ && __SUPABASE_ANON_KEY__);

export const supabase: SupabaseClient | null = supabaseConfigured
  ? createClient(__SUPABASE_URL__, __SUPABASE_ANON_KEY__, {
      auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: false },
    })
  : null;

export function requireSupabase(): SupabaseClient {
  if (supabase === null) throw new Error("SUPABASE_URL / SUPABASE_ANON_KEY were not set when this bundle was built");
  return supabase;
}
