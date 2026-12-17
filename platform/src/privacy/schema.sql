BEGIN;
SELECT pg_advisory_xact_lock(208000);
CREATE TABLE IF NOT EXISTS cloud_login(
    operation text PRIMARY KEY, actor uuid NOT NULL REFERENCES traveler,
    bound text NOT NULL, expires timestamptz NOT NULL, ended boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS cloud_login_ttl ON cloud_login(expires);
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
CREATE TABLE IF NOT EXISTS cloud_run(
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    actor uuid NOT NULL, dream uuid NOT NULL, package text NOT NULL, source text NOT NULL,
    operation text NOT NULL, epoch bigint NOT NULL, expires timestamptz NOT NULL,
    FOREIGN KEY (dream,actor) REFERENCES app_member,
    FOREIGN KEY (dream,package) REFERENCES edition(dream_id,digest),
    UNIQUE(actor,dream,operation)
);
CREATE TABLE IF NOT EXISTS cloud_preference(
    actor uuid NOT NULL REFERENCES traveler, object_id uuid NOT NULL REFERENCES cloud_object(object_id),
    revision bigint NOT NULL, trust text NOT NULL, epoch bigint NOT NULL,
    updated timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(actor,object_id)
);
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
CREATE INDEX IF NOT EXISTS cloud_prompt_expires ON cloud_prompt(expires);
COMMIT;
