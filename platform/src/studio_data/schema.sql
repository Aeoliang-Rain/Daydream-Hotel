BEGIN;
SELECT pg_advisory_xact_lock(208000);
CREATE TABLE IF NOT EXISTS studio_key (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton), fingerprint text NOT NULL
);
CREATE TABLE IF NOT EXISTS studio_authority (
    dream uuid PRIMARY KEY REFERENCES dream, revision bigint NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS studio_delegate (
    dream uuid NOT NULL REFERENCES dream, actor uuid NOT NULL REFERENCES traveler,
    grantor uuid NOT NULL REFERENCES traveler, issued uuid NOT NULL DEFAULT gen_random_uuid(),
    permissions text[] NOT NULL, expires timestamptz NOT NULL,
    PRIMARY KEY(dream,actor)
);
CREATE TABLE IF NOT EXISTS studio_task (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), dream uuid NOT NULL REFERENCES dream,
    actor uuid NOT NULL REFERENCES traveler, batch uuid NOT NULL, fingerprint text NOT NULL,
    kind text NOT NULL CHECK(kind IN ('import','export','migrate')), authority uuid NOT NULL,
    state text NOT NULL CHECK(state IN ('upload','ready','paused','done','cancelled')),
    created timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires timestamptz NOT NULL DEFAULT clock_timestamp()+interval '24 hours',
    progress int NOT NULL DEFAULT 0, total int NOT NULL, sha256 text NOT NULL, source text, package text,
    options bytea NOT NULL, review text, plan text, deadline timestamptz,
    UNIQUE(dream,batch)
);
CREATE INDEX IF NOT EXISTS studio_task_expiry ON studio_task(expires);
CREATE TABLE IF NOT EXISTS studio_part (
    task uuid REFERENCES studio_task ON DELETE CASCADE, pos int NOT NULL,
    payload bytea NOT NULL, sha256 text NOT NULL, PRIMARY KEY(task,pos)
);
CREATE TABLE IF NOT EXISTS studio_commit (
    dream uuid NOT NULL REFERENCES dream, batch uuid NOT NULL, fingerprint text NOT NULL, result jsonb NOT NULL,
    PRIMARY KEY(dream,batch)
);
CREATE SEQUENCE IF NOT EXISTS studio_revision;
COMMIT;
