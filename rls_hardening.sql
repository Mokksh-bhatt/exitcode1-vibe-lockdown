-- Copy-paste Supabase Postgres hardening template (ExitCode 1)
-- Never rely on client-side checks or USING (true) in production tables.

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

-- Drop dangerous open policies created by "make it work" prompts
DROP POLICY IF EXISTS "allow_all" ON public.profiles;
DROP POLICY IF EXISTS "allow_all" ON public.invoices;

-- Enforce strict per-user isolation backed by verified auth.uid()
CREATE POLICY "profiles_owner_only_select"
ON public.profiles
FOR SELECT
TO authenticated
USING (auth.uid() = user_id);

CREATE POLICY "profiles_owner_only_update"
ON public.profiles
FOR UPDATE
TO authenticated
USING (auth.uid() = user_id)
WITH CHECK (auth.uid() = user_id);

CREATE POLICY "invoices_owner_only_select"
ON public.invoices
FOR SELECT
TO authenticated
USING (auth.uid() = user_id);

-- Lock down default schema grants so anonymous users cannot list tables
REVOKE ALL ON TABLE public.profiles FROM anon;
REVOKE ALL ON TABLE public.invoices FROM anon;
