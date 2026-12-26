BEGIN;
SELECT pg_advisory_xact_lock(208000);
-- Current ACL, separate from the data journal. Rejoining issues a new
-- admission. Neither an old object nor a restored preview grants access.
CREATE TABLE IF NOT EXISTS encrypted_recipient(
    owner uuid NOT NULL REFERENCES traveler,
    object_id uuid NOT NULL REFERENCES cloud_object(object_id),
    item uuid NOT NULL,
    actor uuid NOT NULL REFERENCES traveler,
    admission uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    history text NOT NULL CHECK(history IN ('future','current','history')),
    snapshot uuid NOT NULL,
    boundary bigint NOT NULL,
    PRIMARY KEY(owner,object_id,item,actor),
    CHECK (owner<>actor)
);
-- A missing range keeps the original three scopes. Both bounds are UTC
-- milliseconds, applied only to historical revisions of this one item.
ALTER TABLE encrypted_recipient ADD COLUMN IF NOT EXISTS history_from_ms bigint;
ALTER TABLE encrypted_recipient ADD COLUMN IF NOT EXISTS history_until_ms bigint;
-- Only immutable version metadata is indexed. Payloads and initial device
-- envelopes live in the existing journal and retain its redundancy.
CREATE TABLE IF NOT EXISTS encrypted_edition(
    version uuid PRIMARY KEY,
    owner uuid NOT NULL REFERENCES traveler,
    object_id uuid NOT NULL REFERENCES cloud_object(object_id),
    item uuid NOT NULL,
    parent uuid,
    file_id uuid UNIQUE REFERENCES attachment ON DELETE SET NULL,
    change_id bigint NOT NULL,
    digest text NOT NULL,
    created timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE encrypted_edition ADD COLUMN IF NOT EXISTS acl_revision bigint NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS encrypted_history ON encrypted_edition(owner,object_id,item,change_id);
CREATE INDEX IF NOT EXISTS encrypted_edition_file_id ON encrypted_edition(file_id) WHERE file_id IS NOT NULL;
-- One additional signed key envelope per version and authorized device.
-- Scope is always checked against the live admission or the owner.
CREATE TABLE IF NOT EXISTS encrypted_release(
    version uuid NOT NULL REFERENCES encrypted_edition,
    recipient uuid NOT NULL REFERENCES device_identity,
    admission uuid NOT NULL,
    wrapper jsonb NOT NULL,
    PRIMARY KEY(version,recipient)
);
CREATE INDEX IF NOT EXISTS encrypted_release_admission ON encrypted_release(admission);
COMMIT;
