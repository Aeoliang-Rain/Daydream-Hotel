-- Install in the Forgejo database before registering any release runner.
-- Only the dispatcher can open a held job. Never infer trust from its label.
BEGIN;
CREATE TABLE IF NOT EXISTS release_dispatch (
 job_id bigint PRIMARY KEY, run_id bigint NOT NULL, commit_sha text NOT NULL,
 workflow_digest text NOT NULL, payload_digest bytea NOT NULL, attempt bigint NOT NULL
);
REVOKE ALL ON release_dispatch FROM PUBLIC;
CREATE OR REPLACE FUNCTION hold_release_job() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
 IF EXISTS (SELECT 1 FROM jsonb_array_elements_text(NEW.runs_on::jsonb) AS label
            WHERE lower(trim(label))='daydream-release') AND NOT EXISTS (
   SELECT 1 FROM public.release_dispatch d WHERE d.job_id=NEW.id
   AND d.run_id=NEW.run_id AND d.commit_sha=NEW.commit_sha AND d.attempt=NEW.attempt
   AND d.payload_digest=sha256(NEW.workflow_payload)
   AND d.workflow_digest='f64f0e4926383c9777a4b65251ac03401ba03ba74a7c4fdb20531360bc3be52d'
 ) THEN
   NEW.runs_on := '["daydream-held"]';
 END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS hold_release ON action_run_job;
CREATE TRIGGER hold_release BEFORE INSERT OR UPDATE OF attempt,runs_on,workflow_payload ON action_run_job
FOR EACH ROW EXECUTE FUNCTION hold_release_job();
UPDATE action_run_job SET runs_on=runs_on WHERE runs_on ILIKE '%daydream-release%';
COMMIT;
