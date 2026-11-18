-- 003_match_knowledge_fn.sql
-- Parameterized cosine-similarity search (<=>) so the API never builds vector SQL from strings.

SET search_path = public, extensions;

CREATE FUNCTION public.match_knowledge(
  query_embedding vector(1536),
  match_count INT DEFAULT 5,
  filter_category TEXT DEFAULT NULL
)
RETURNS TABLE (
  id TEXT,
  category TEXT,
  name TEXT,
  tactic TEXT,
  description TEXT,
  mitigation TEXT,
  detection TEXT,
  url TEXT,
  similarity DOUBLE PRECISION
)
LANGUAGE sql STABLE
SET search_path = public, extensions
AS $$
  SELECT
    k.id, k.category, k.name, k.tactic, k.description, k.mitigation, k.detection, k.url,
    1 - (k.embedding <=> query_embedding) AS similarity
  FROM public.mitre_knowledge_base k
  WHERE filter_category IS NULL OR k.category = filter_category
  ORDER BY k.embedding <=> query_embedding
  LIMIT LEAST(GREATEST(match_count, 1), 20)
$$;

-- Backend (service role / owner) only.
REVOKE ALL ON FUNCTION public.match_knowledge(vector, INT, TEXT) FROM PUBLIC, anon, authenticated;
