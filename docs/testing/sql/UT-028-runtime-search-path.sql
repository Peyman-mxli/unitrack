-- UT-028 - Restrict Runtime Search Path
-- Description: Resolve unqualified application SQL within the private UniTrack schema.
-- Applied in dedicated project; verify authenticated session behavior independently.
ALTER ROLE unitrack_runtime IN DATABASE postgres SET search_path TO unitrack, pg_temp;
