BEGIN;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, rauthy_revocation_ro;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, rauthy_revocation_ro;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC, rauthy_revocation_ro;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- Serialize issuance with changes to users.enabled. The row lock lasts until
-- commit, even when the issuer read an enabled user much earlier.
CREATE OR REPLACE FUNCTION public.rauthy_guard_credential_write()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE
 v_enabled boolean;
BEGIN
 IF NEW.user_id IS NULL THEN RETURN NEW; END IF;
 IF TG_TABLE_NAME = 'sessions' THEN
   IF NEW.state = 'logged_out' THEN RETURN NEW; END IF;
 END IF;
 SELECT u.enabled INTO v_enabled FROM public.users u WHERE u.id = NEW.user_id FOR SHARE;
 IF v_enabled IS DISTINCT FROM true THEN
   RAISE EXCEPTION 'Credential subject is not enabled' USING ERRCODE = 'check_violation';
 END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.rauthy_guard_credential_write() FROM PUBLIC, rauthy_revocation_ro;
CREATE OR REPLACE TRIGGER guard_credential_write BEFORE INSERT OR UPDATE ON public.sessions
 FOR EACH ROW EXECUTE FUNCTION public.rauthy_guard_credential_write();
CREATE OR REPLACE TRIGGER guard_credential_write BEFORE INSERT OR UPDATE ON public.refresh_tokens
 FOR EACH ROW EXECUTE FUNCTION public.rauthy_guard_credential_write();
CREATE OR REPLACE TRIGGER guard_credential_write BEFORE INSERT OR UPDATE ON public.refresh_tokens_devices
 FOR EACH ROW EXECUTE FUNCTION public.rauthy_guard_credential_write();

-- Replace the previous two-column result atomically with its grants.
DROP FUNCTION IF EXISTS public.rauthy_count_active_tokens(text);
CREATE FUNCTION public.rauthy_count_active_tokens(p_user_id text)
RETURNS TABLE (plain_count integer, device_count integer, session_count integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
 v_enabled boolean;
BEGIN
 -- A missing or enabled user must never produce zero counts.
 IF current_setting('transaction_isolation') <> 'read committed'
    OR NOT EXISTS (SELECT FROM public.users WHERE id=p_user_id AND enabled IS FALSE)
 THEN RETURN; END IF;
 -- Wait out in-flight writers, then use fresh snapshots after the lock wait.
 LOCK TABLE public.sessions, public.refresh_tokens, public.refresh_tokens_devices IN SHARE MODE;
 SELECT u.enabled INTO v_enabled FROM public.users u WHERE u.id = p_user_id FOR SHARE;
 IF v_enabled IS DISTINCT FROM false THEN RETURN; END IF;
 RETURN QUERY
 SELECT (SELECT count(*)::integer FROM public.refresh_tokens WHERE user_id=p_user_id),
        (SELECT count(*)::integer FROM public.refresh_tokens_devices WHERE user_id=p_user_id),
        (SELECT count(*)::integer FROM public.sessions
          WHERE user_id=p_user_id AND state IS DISTINCT FROM 'logged_out');
END;
$$;
REVOKE ALL ON FUNCTION public.rauthy_count_active_tokens(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rauthy_count_active_tokens(text) TO rauthy_revocation_ro;
COMMIT;
