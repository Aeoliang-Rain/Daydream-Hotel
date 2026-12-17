BEGIN;
SELECT pg_advisory_xact_lock(208000);
CREATE TABLE IF NOT EXISTS hotel_instance(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 id uuid NOT NULL UNIQUE, epoch bigint NOT NULL DEFAULT 1, schema_version int NOT NULL DEFAULT 1
);
ALTER TABLE hotel_instance ADD COLUMN IF NOT EXISTS login_modes text[] NOT NULL DEFAULT ARRAY['external','internal']::text[];
ALTER TABLE hotel_instance ADD COLUMN IF NOT EXISTS login_revision bigint NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS traveler(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), subject text UNIQUE NOT NULL, name text NOT NULL,
 enabled boolean NOT NULL DEFAULT true, operator boolean NOT NULL DEFAULT false,
 creator boolean NOT NULL DEFAULT false, revision bigint NOT NULL DEFAULT 0, favorites uuid[] NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS dream (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), owner_id uuid NOT NULL REFERENCES traveler,
 slug text UNIQUE NOT NULL, title text NOT NULL, about text NOT NULL, category text NOT NULL,
 source text NOT NULL, recommended boolean NOT NULL DEFAULT false,
 current_digest text, created timestamptz NOT NULL DEFAULT now(), published timestamptz
);
CREATE TABLE IF NOT EXISTS edition(
 dream_id uuid REFERENCES dream, digest text NOT NULL, version text NOT NULL, revision text NOT NULL,
 sdk int NOT NULL, manifest jsonb NOT NULL, revoked boolean NOT NULL DEFAULT false, until_time timestamptz,
 PRIMARY KEY(dream_id,digest)
);
CREATE TABLE IF NOT EXISTS build_job(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), dream_id uuid NOT NULL REFERENCES dream,
 revision text NOT NULL, created timestamptz NOT NULL DEFAULT now(), status text NOT NULL DEFAULT 'queued',
 digest text, UNIQUE(dream_id,revision)
);
CREATE TABLE IF NOT EXISTS review(
 dream_id uuid REFERENCES dream, traveler_id uuid REFERENCES traveler, score int CHECK(score BETWEEN 1 AND 5),
 body text NOT NULL, PRIMARY KEY(dream_id,traveler_id)
);
CREATE TABLE IF NOT EXISTS record_blob(
 digest text PRIMARY KEY, payload bytea NOT NULL, replica bytea NOT NULL
);
CREATE TABLE IF NOT EXISTS journal(
 change_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, traveler_id uuid NOT NULL REFERENCES traveler,
 dream_id uuid NOT NULL REFERENCES dream, k text NOT NULL, digest text REFERENCES record_blob,
 request_id uuid NOT NULL, UNIQUE(traveler_id,dream_id,request_id)
);
CREATE INDEX IF NOT EXISTS journal_history ON journal(traveler_id,dream_id,k,change_id DESC);
CREATE TABLE IF NOT EXISTS checkpoint(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), boundary bigint NOT NULL, captured timestamptz NOT NULL DEFAULT now(),
 slot bigint UNIQUE, locked boolean NOT NULL DEFAULT false
);
CREATE TABLE IF NOT EXISTS erase_barrier(
 traveler_id uuid REFERENCES traveler,dream_id uuid REFERENCES dream,k text NOT NULL, through_id bigint NOT NULL,
 PRIMARY KEY(traveler_id,dream_id,k)
);
CREATE TABLE IF NOT EXISTS event_log(
 n bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(),
 actor uuid REFERENCES traveler, action text NOT NULL, detail jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS grants_v2(
 traveler_id uuid REFERENCES traveler, dream_id uuid REFERENCES dream, cap text NOT NULL,
 PRIMARY KEY(traveler_id,dream_id,cap)
);
ALTER TABLE edition ADD COLUMN IF NOT EXISTS signature bytea;
ALTER TABLE build_job ADD COLUMN IF NOT EXISTS claimed timestamptz;
CREATE INDEX IF NOT EXISTS next_job ON build_job(created) WHERE status IN ('queued','building');
CREATE TABLE IF NOT EXISTS activity(
  traveler_id uuid REFERENCES traveler, dream_id uuid REFERENCES dream, stamp timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(traveler_id,dream_id)
);
CREATE INDEX IF NOT EXISTS activity_by_dream ON activity(dream_id,stamp);
CREATE TABLE IF NOT EXISTS restore_review (
 actor uuid PRIMARY KEY REFERENCES traveler ON DELETE CASCADE,
 token_hash text NOT NULL, plan_hash text NOT NULL, expires timestamptz NOT NULL
);
COMMIT;
