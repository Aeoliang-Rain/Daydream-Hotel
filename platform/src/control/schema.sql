BEGIN;
SELECT pg_advisory_xact_lock(208000);
-- Identifiers are local to one policy layer. An instance group with the
-- same id as a dream group cannot contribute any membership to it.
CREATE TABLE IF NOT EXISTS sdk_subject (
    dream uuid REFERENCES dream,
    kind text NOT NULL CHECK (kind IN ('role','group')),
    id uuid NOT NULL,
    label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 96),
    UNIQUE NULLS NOT DISTINCT(dream,kind,id)
);
CREATE TABLE IF NOT EXISTS sdk_group_role (
    dream uuid REFERENCES dream,
    group_id uuid NOT NULL,
    role_id uuid NOT NULL,
    UNIQUE NULLS NOT DISTINCT(dream,group_id,role_id)
);
-- An instance can narrow a specific dream without editing the dream's own rules.
CREATE TABLE IF NOT EXISTS sdk_dream_rule (
    dream uuid NOT NULL REFERENCES dream,
    cap text NOT NULL,
    rules jsonb NOT NULL,
    PRIMARY KEY(dream,cap)
);
-- A null instance target is one shared ceiling. A null person or dream target
-- is a default for each individual person or dream.
CREATE TABLE IF NOT EXISTS sdk_budget (
    scope text NOT NULL CHECK(scope IN ('instance','person','dream','member')),
    target uuid,
    subscriptions int CHECK(subscriptions BETWEEN 0 AND 1000000),
    interval_ms int CHECK(interval_ms BETWEEN 250 AND 60000),
    records_per_minute int CHECK(records_per_minute BETWEEN 0 AND 10000000),
    functions_per_minute int CHECK(functions_per_minute BETWEEN 0 AND 10000000),
    upload_bytes int CHECK(upload_bytes BETWEEN 0 AND 1073741824),
    connector_calls_per_minute int CHECK(connector_calls_per_minute BETWEEN 0 AND 10000000),
    connector_cost_per_day bigint CHECK(connector_cost_per_day BETWEEN 0 AND 9007199254740991),
    CHECK(scope<>'instance' OR target IS NULL),
    CHECK(scope<>'member' OR target IS NOT NULL),
    UNIQUE NULLS NOT DISTINCT(scope,target)
);
ALTER TABLE sdk_budget ADD COLUMN IF NOT EXISTS location_interval_ms int CHECK(location_interval_ms BETWEEN 1000 AND 600000);
INSERT INTO sdk_policy(dream,cap,mode,rules) VALUES
(NULL,'captureBackgroundCamera','disabled','[]'),
(NULL,'captureBackgroundScreen','disabled','[]') ON CONFLICT DO NOTHING;
INSERT INTO sdk_policy(dream,cap,mode,rules) VALUES(NULL,'locationBackground','disabled','[]') ON CONFLICT DO NOTHING;
ALTER TABLE sdk_budget ADD COLUMN IF NOT EXISTS compute_slots int CHECK(compute_slots BETWEEN 0 AND 8);
ALTER TABLE sdk_budget ADD COLUMN IF NOT EXISTS compute_memory_mib int CHECK(compute_memory_mib BETWEEN 0 AND 16);
ALTER TABLE sdk_budget ADD COLUMN IF NOT EXISTS compute_buffer int CHECK(compute_buffer BETWEEN 0 AND 262144);
ALTER TABLE sdk_budget ADD COLUMN IF NOT EXISTS compute_time_ms int CHECK(compute_time_ms BETWEEN 0 AND 30000);
ALTER TABLE sdk_budget ADD COLUMN IF NOT EXISTS compute_idle_ms int CHECK(compute_idle_ms BETWEEN 1000 AND 300000);
ALTER TABLE sdk_budget ADD COLUMN IF NOT EXISTS compute_input int CHECK(compute_input BETWEEN 0 AND 16384);
ALTER TABLE sdk_budget ADD COLUMN IF NOT EXISTS compute_output int CHECK(compute_output BETWEEN 0 AND 65536);
ALTER TABLE sdk_budget ADD COLUMN IF NOT EXISTS clipboard_bytes int CHECK(clipboard_bytes BETWEEN 0 AND 8388608);
INSERT INTO sdk_subject(dream,kind,id,label)
SELECT dream,'role',r,r::text FROM sdk_membership CROSS JOIN LATERAL unnest(roles) r
UNION SELECT dream,'group',g,g::text FROM sdk_membership CROSS JOIN LATERAL unnest(groups) g
ON CONFLICT DO NOTHING;
CREATE INDEX IF NOT EXISTS sdk_policy_audit ON event_log ((detail->>'dream'),n DESC)
    WHERE action IN ('setSdkPolicy','setMembership','setQuota','trustReader','decideAccess','requestAccess');
CREATE UNIQUE INDEX IF NOT EXISTS first_daily_boundary_denial
    ON event_log (actor, ((at AT TIME ZONE 'UTC')::date), (detail->>'command'), (detail->>'reason'))
    WHERE action='boundaryDenied';

INSERT INTO sdk_policy(dream,cap,mode,rules) VALUES
 (NULL,'backgroundTask','open','[]'), (NULL,'backgroundLong','disabled','[]') ON CONFLICT DO NOTHING;
ALTER TABLE sdk_budget ADD COLUMN IF NOT EXISTS background_seconds int CHECK(background_seconds BETWEEN 0 AND 3600);
ALTER TABLE sdk_budget ADD COLUMN IF NOT EXISTS background_interval_ms int CHECK(background_interval_ms BETWEEN 1000 AND 60000);
CREATE TABLE IF NOT EXISTS background_choice (
 actor uuid REFERENCES traveler ON DELETE CASCADE, dream uuid REFERENCES dream ON DELETE CASCADE,
 pending_until timestamptz, blocked boolean NOT NULL DEFAULT false, revision uuid NOT NULL DEFAULT gen_random_uuid(), PRIMARY KEY(actor,dream)
);
-- Ephemeral only. The choice is durable, the active process never is.
CREATE TABLE IF NOT EXISTS background_execution (
 actor uuid, dream uuid, id uuid UNIQUE NOT NULL DEFAULT gen_random_uuid(),
 login uuid NOT NULL, epoch bigint NOT NULL, scope text NOT NULL,
 mode text NOT NULL CHECK(mode IN ('limited','long')), module text NOT NULL, action text NOT NULL,
 started timestamptz NOT NULL DEFAULT clock_timestamp(),
 deadline timestamptz, expires timestamptz NOT NULL,
 steps bigint NOT NULL DEFAULT 0, bytes bigint NOT NULL DEFAULT 0, busy boolean NOT NULL DEFAULT false,
 next_step timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(actor,dream), FOREIGN KEY(actor,dream) REFERENCES background_choice ON DELETE CASCADE
);

-- Only active capability combinations get a row. A denied scope is deleted
-- in the same policy transaction and can never reuse its serial after reopening.
CREATE TABLE IF NOT EXISTS device_scope (
    actor uuid REFERENCES traveler ON DELETE CASCADE,
    dream uuid REFERENCES dream ON DELETE CASCADE,
    caps text[] NOT NULL,
    ceiling int NOT NULL,
    revision bigserial PRIMARY KEY,
    UNIQUE(actor,dream,caps)
);
COMMIT;
