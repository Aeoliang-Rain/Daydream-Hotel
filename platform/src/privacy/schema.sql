BEGIN;
SELECT pg_advisory_xact_lock(208000);
CREATE TABLE IF NOT EXISTS cloud_login(
    operation text PRIMARY KEY, actor uuid NOT NULL REFERENCES traveler,
    bound text NOT NULL, expires timestamptz NOT NULL, ended boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS cloud_login_ttl ON cloud_login(expires);
CREATE INDEX IF NOT EXISTS cloud_login_actor_active ON cloud_login(actor,expires) WHERE NOT ended;
CREATE TABLE IF NOT EXISTS cloud_object(
    dream uuid NOT NULL REFERENCES dream, resource text NOT NULL, kind text NOT NULL,
    object_id uuid UNIQUE NOT NULL DEFAULT gen_random_uuid(),
    declaration jsonb NOT NULL, revision bigint NOT NULL, encrypted boolean NOT NULL,
    PRIMARY KEY (dream,resource)
);
CREATE TABLE IF NOT EXISTS cloud_folder(
    file_id uuid PRIMARY KEY REFERENCES attachment ON DELETE CASCADE,
    object_id uuid NOT NULL REFERENCES cloud_object(object_id)
);
CREATE INDEX IF NOT EXISTS cloud_folder_object ON cloud_folder(object_id,file_id);
CREATE TABLE IF NOT EXISTS cloud_run(
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    actor uuid NOT NULL, dream uuid NOT NULL, package text NOT NULL, source text NOT NULL,
    operation text NOT NULL, epoch bigint NOT NULL, expires timestamptz NOT NULL,
    FOREIGN KEY (dream,actor) REFERENCES app_member,
    FOREIGN KEY (dream,package) REFERENCES edition(dream_id,digest)
);
-- The regular frontend owns the empty reader. Each paired reader runs
-- independently. Never attach a tool to an existing frontend preference.
ALTER TABLE cloud_run ADD COLUMN IF NOT EXISTS reader text NOT NULL DEFAULT '';
ALTER TABLE cloud_run DROP CONSTRAINT IF EXISTS cloud_run_actor_dream_operation_key;
CREATE UNIQUE INDEX IF NOT EXISTS cloud_run_reader ON cloud_run(actor,dream,operation,reader);
-- Private streams belong to the verified run and object. They must retire
-- before a remembered choice or run is reused by a new caller. Pre-upgrade
-- cursors without this binding cannot resume a private stream.
DO $upgrade$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid='managed_subscription'::regclass
        AND attname='private_run' AND NOT attisdropped) THEN
        -- Legacy subscriptions have no trustworthy object marker. Reset only
        -- ephemeral streams for actor/dream pairs with an existing cloud run.
        DELETE FROM managed_subscription s USING cloud_run r WHERE r.actor=s.actor AND r.dream=s.dream;
        ALTER TABLE managed_subscription ADD COLUMN private_run uuid REFERENCES cloud_run ON DELETE CASCADE;
    END IF;
END;
$upgrade$;
ALTER TABLE managed_subscription ADD COLUMN IF NOT EXISTS private_object uuid REFERENCES cloud_object(object_id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS managed_private_streams ON managed_subscription(private_run,private_object) WHERE private_run IS NOT NULL;
CREATE INDEX IF NOT EXISTS managed_private_objects ON managed_subscription(private_object,actor) WHERE private_object IS NOT NULL;
CREATE TABLE IF NOT EXISTS cloud_preference(
    actor uuid NOT NULL REFERENCES traveler, object_id uuid NOT NULL REFERENCES cloud_object(object_id),
    revision bigint NOT NULL, trust text NOT NULL, epoch bigint NOT NULL,
    updated timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(actor,object_id)
);
ALTER TABLE cloud_preference ADD COLUMN IF NOT EXISTS package text;
ALTER TABLE cloud_preference ADD COLUMN IF NOT EXISTS local_digest text;
CREATE TABLE IF NOT EXISTS cloud_run_preference(
    run uuid NOT NULL REFERENCES cloud_run ON DELETE CASCADE,
    object_id uuid NOT NULL REFERENCES cloud_object(object_id), revision bigint NOT NULL,
    PRIMARY KEY(run,object_id)
);
CREATE TABLE IF NOT EXISTS cloud_prompt(
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    run uuid NOT NULL REFERENCES cloud_run ON DELETE CASCADE, request uuid NOT NULL,
    object_id uuid NOT NULL REFERENCES cloud_object(object_id),
    fingerprint text NOT NULL, mode text NOT NULL, transport text NOT NULL,
    display jsonb NOT NULL, revision bigint NOT NULL, login_revision bigint NOT NULL,
    expires timestamptz NOT NULL DEFAULT clock_timestamp()+interval '180 seconds',
    choice text CHECK(choice IN ('once','running','remember','cancel')),
    used boolean NOT NULL DEFAULT false,
    UNIQUE(run,request)
);
CREATE INDEX IF NOT EXISTS cloud_expires ON cloud_run(expires);
CREATE INDEX IF NOT EXISTS cloud_run_dream_package ON cloud_run(dream,package);
CREATE INDEX IF NOT EXISTS cloud_prompt_expires ON cloud_prompt(expires);
CREATE INDEX IF NOT EXISTS cloud_prompt_object ON cloud_prompt(object_id);
CREATE TABLE IF NOT EXISTS cloud_manage_prompt(
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    actor uuid NOT NULL REFERENCES traveler,
    operation text NOT NULL,
    product text NOT NULL,
    mode text NOT NULL,
    transport text NOT NULL,
    focus text NOT NULL DEFAULT 'all',
    target_object uuid,
    display jsonb NOT NULL,
    login_revision bigint NOT NULL,
    expires timestamptz NOT NULL DEFAULT clock_timestamp()+interval '180 seconds',
    action_taken jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cloud_manage_prompt_expires ON cloud_manage_prompt(expires);
CREATE INDEX IF NOT EXISTS cloud_manage_prompt_active ON cloud_manage_prompt(actor,operation,expires) WHERE action_taken IS NULL;
-- Keep the declaration lineage even when a resource leaves the manifest.
CREATE TABLE IF NOT EXISTS privacy_extent(
    dream uuid NOT NULL REFERENCES dream, location text NOT NULL, resource text NOT NULL,
    package text NOT NULL, definition jsonb NOT NULL, baseline jsonb NOT NULL,
    active boolean NOT NULL, PRIMARY KEY(dream,location,resource)
);
CREATE TABLE IF NOT EXISTS privacy_correction(
    dream uuid NOT NULL REFERENCES dream, resource text NOT NULL, location text NOT NULL,
    prior text NOT NULL, package text NOT NULL, reviewer uuid NOT NULL,
    old_declaration jsonb NOT NULL, new_declaration jsonb NOT NULL,
    reviewed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(dream,package,location,resource)
);
COMMIT;
