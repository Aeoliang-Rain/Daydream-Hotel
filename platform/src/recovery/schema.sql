BEGIN;
SELECT pg_advisory_xact_lock(208000);

-- Keep the recovery graph independent from authentication and ownership.
-- A profile revision contains only explicitly listed user preferences.
CREATE TABLE IF NOT EXISTS recovery_profile(
  n bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  traveler uuid NOT NULL REFERENCES traveler, digest text NOT NULL REFERENCES record_blob
);
CREATE INDEX IF NOT EXISTS profile_history ON recovery_profile(traveler,n DESC);
CREATE INDEX IF NOT EXISTS profile_payload ON recovery_profile(digest);
CREATE INDEX IF NOT EXISTS version_payload ON journal(digest);
CREATE TABLE IF NOT EXISTS recovery_guard(
  point uuid PRIMARY KEY, actor uuid NOT NULL REFERENCES traveler,
  source uuid NOT NULL, created timestamptz NOT NULL DEFAULT now(),
  dream uuid REFERENCES dream, kind text NOT NULL CHECK(kind IN ('import','migrate','restore')),
  CHECK(kind='restore' OR dream IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS recovery_guard_scope ON recovery_guard(dream, point);
CREATE TABLE IF NOT EXISTS recovery_delegate(
  dream uuid NOT NULL REFERENCES dream, actor uuid NOT NULL REFERENCES traveler,
  grantor uuid NOT NULL REFERENCES traveler, issued uuid NOT NULL DEFAULT gen_random_uuid(),
  expires timestamptz NOT NULL, PRIMARY KEY(dream,actor)
);
-- A compact receipt keeps the original request id, revision and fingerprint
-- idempotent after a superseded and unreachable payload has been collected.
CREATE TABLE IF NOT EXISTS recovery_receipt(
  traveler_id uuid NOT NULL REFERENCES traveler, dream_id uuid NOT NULL REFERENCES dream,
  request_id uuid NOT NULL, change_id bigint NOT NULL, k text NOT NULL, digest text,
  PRIMARY KEY(traveler_id,dream_id,request_id)
);
CREATE TABLE IF NOT EXISTS recovery_meter(
  sampled timestamptz PRIMARY KEY DEFAULT date_trunc('hour',clock_timestamp()),
  destination text NOT NULL, available bigint, in_flight bigint NOT NULL, capacity bigint,
  logical bigint NOT NULL, db_bytes bigint NOT NULL, pressure text NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_pressure(
  destination text PRIMARY KEY, phase text NOT NULL, free_before bigint, pending uuid,
  changed timestamptz NOT NULL DEFAULT clock_timestamp()
);
-- Project only current account and access metadata. Recovery never copies a
-- past audience back into a table or grants a file with its parent record.
CREATE OR REPLACE VIEW recovery_active_member AS
 SELECT m.dream,m.account,m.member
 FROM app_member m JOIN traveler t ON t.id=m.account AND t.enabled
 JOIN grants_v2 g ON g.dream_id=m.dream AND g.traveler_id=m.account AND g.cap='open'
 WHERE NOT EXISTS (SELECT FROM legal_restriction r WHERE r.account=m.account);
CREATE OR REPLACE VIEW recovery_file_reader AS
 SELECT f.file_id,m.account
 FROM managed_file_permission f JOIN attachment a ON a.id=f.file_id
 JOIN recovery_active_member owner ON owner.account=a.traveler_id AND owner.dream=a.dream_id
 JOIN recovery_active_member m ON m.dream=a.dream_id AND m.account<>a.traveler_id
 LEFT JOIN managed_item i ON i.id=f.linked AND i.owner=a.traveler_id AND i.dream=a.dream_id
 LEFT JOIN managed_contract c ON c.dream=i.dream AND c.resource=i.resource
 LEFT JOIN live_record_size l ON (l.traveler_id,l.dream_id,l.k)=(i.owner,i.dream,i.ledger)
 WHERE m.member=ANY(f.independent) OR (l.k IS NOT NULL AND m.member=ANY(f.ceiling)
    AND c.tables->i.collection->>'permission' IN ('members','readOnly'));

-- Both preview and execution apply the same protection and reference rules
-- as the capacity report. Expired reservations remain references until the
-- dedicated staging sweep has actually released them under the object lock.
CREATE OR REPLACE VIEW recovery_file_state AS
 SELECT p.*,p.reason IN ('expired','unreferenced') AND
    NOT EXISTS (SELECT FROM encrypted_edition e WHERE e.file_id=p.id) AS disposable
 FROM legal_attachment_protection p;
CREATE OR REPLACE FUNCTION recovery_chunk_usage(k text)
RETURNS TABLE(refs bigint,staged bigint,quarantined boolean) LANGUAGE sql STABLE AS $$
 SELECT (SELECT count(*) FROM attachment_chunk c WHERE c.object_key=k),
        (SELECT count(*) FROM chunk_staging s WHERE s.object_key=k),
        EXISTS(SELECT FROM quarantine q WHERE q.old_object=k)
$$;

CREATE OR REPLACE FUNCTION recovery_snapshot(u uuid, display_name text, pinned uuid[])
RETURNS void LANGUAGE plpgsql AS $$
DECLARE data bytea;
DECLARE h text;
BEGIN
  PERFORM pg_advisory_xact_lock_shared(208001);
  data := convert_to(jsonb_build_object('name',display_name,'favorites',pinned)::text,'UTF8');
  h := encode(sha256(data),'hex');
  INSERT INTO record_blob(digest,payload,replica) VALUES(h,data,data) ON CONFLICT DO NOTHING;
  INSERT INTO recovery_profile(traveler,digest) VALUES(u,h);
END
$$;
CREATE OR REPLACE FUNCTION recovery_remember() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='INSERT' OR (NEW.name,NEW.favorites) IS DISTINCT FROM (OLD.name,OLD.favorites) THEN
    PERFORM recovery_snapshot(NEW.id,NEW.name,NEW.favorites);
  END IF;
  RETURN NEW;
END
$$;
DO $$
BEGIN
  IF NOT EXISTS(SELECT FROM pg_trigger WHERE tgrelid='traveler'::regclass AND tgname='recovery_profiles') THEN
    CREATE TRIGGER recovery_profiles AFTER INSERT OR UPDATE OF name,favorites ON traveler
      FOR EACH ROW EXECUTE FUNCTION recovery_remember();
  END IF;
END
$$;
COMMIT;

BEGIN;
SELECT pg_advisory_xact_lock(208000);
CREATE TABLE IF NOT EXISTS recovery_thresholds(
 destination text PRIMARY KEY, revision bigint NOT NULL CHECK(revision>0),
 warning int NOT NULL CHECK(warning BETWEEN 1 AND 99),
 reserve int NOT NULL CHECK(reserve>=0 AND reserve<warning),
 minimum bigint NOT NULL CHECK(minimum BETWEEN 0 AND 9007199254740991)
);
COMMIT;
