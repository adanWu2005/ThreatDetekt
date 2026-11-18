-- 002_rls_policies.sql
-- Row Level Security. The FastAPI backend connects with a privileged role (bypasses RLS)
-- and is the ONLY writer. Browser clients (Supabase anon/authenticated keys) get read-only
-- access, and only if they are registered in soc_members. No INSERT/UPDATE/DELETE policies
-- exist for client roles, so those operations are denied by default.

SET search_path = public, extensions;

CREATE FUNCTION public.current_soc_role() RETURNS soc_role
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = public
AS $$
  SELECT role FROM public.soc_members WHERE user_id = auth.uid()
$$;

REVOKE ALL ON FUNCTION public.current_soc_role() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.current_soc_role() TO authenticated;

ALTER TABLE soc_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_tool_traces ENABLE ROW LEVEL SECURITY;
ALTER TABLE response_actions ENABLE ROW LEVEL SECURITY;
ALTER TABLE mitre_knowledge_base ENABLE ROW LEVEL SECURITY;

CREATE POLICY soc_members_read ON soc_members FOR SELECT TO authenticated
  USING (user_id = auth.uid() OR public.current_soc_role() = 'SOC_ADMIN');

CREATE POLICY incidents_read ON incidents FOR SELECT TO authenticated
  USING (public.current_soc_role() IS NOT NULL);

CREATE POLICY security_logs_read ON security_logs FOR SELECT TO authenticated
  USING (public.current_soc_role() IS NOT NULL);

CREATE POLICY incident_tool_traces_read ON incident_tool_traces FOR SELECT TO authenticated
  USING (public.current_soc_role() IS NOT NULL);

CREATE POLICY response_actions_read ON response_actions FOR SELECT TO authenticated
  USING (public.current_soc_role() IS NOT NULL);

CREATE POLICY mitre_knowledge_base_read ON mitre_knowledge_base FOR SELECT TO authenticated
  USING (public.current_soc_role() IS NOT NULL);
