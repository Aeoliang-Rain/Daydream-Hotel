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
  source uuid NOT NULL, created timestamptz NOT NULL DEFAULT now()
);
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
    LOCK traveler IN SHARE ROW EXCLUSIVE MODE;
    PERFORM recovery_snapshot(t.id,t.name,t.favorites) FROM traveler t
    WHERE NOT EXISTS(SELECT 1 FROM recovery_profile p WHERE p.traveler=t.id);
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
