BEGIN;
SELECT pg_advisory_xact_lock(208000);

-- RFC 9420 MLS Delivery Service control plane.
-- Security state is intentionally separate from rewindable dream/traveler journals:
-- restoring dream data MUST NEVER roll back MLS epochs, consumed KeyPackages, or removals.

CREATE TABLE IF NOT EXISTS mls_key_package (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    instance_id uuid NOT NULL REFERENCES hotel_instance(id),
    traveler_id uuid NOT NULL REFERENCES traveler,
    device_id uuid NOT NULL REFERENCES device_identity,
    dream_id uuid REFERENCES dream,
    ciphersuite int NOT NULL CHECK (ciphersuite = 1),
    package_bytes bytea NOT NULL CHECK (octet_length(package_bytes) BETWEEN 64 AND 65536),
    digest text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '30 days',
    consumed_at timestamptz
);
ALTER TABLE mls_key_package ADD COLUMN IF NOT EXISTS dream_id uuid REFERENCES dream;
CREATE INDEX IF NOT EXISTS mls_kp_available
    ON mls_key_package(device_id, created_at)
    WHERE consumed_at IS NULL;
CREATE INDEX IF NOT EXISTS mls_kp_available_dream
    ON mls_key_package(dream_id, device_id, created_at)
    WHERE consumed_at IS NULL;
CREATE INDEX IF NOT EXISTS mls_kp_cleanup
    ON mls_key_package(expires_at, consumed_at);
CREATE INDEX IF NOT EXISTS mls_kp_consumed_at
    ON mls_key_package(consumed_at)
    WHERE consumed_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS mls_group (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    dream_id uuid NOT NULL REFERENCES dream,
    owner_id uuid NOT NULL REFERENCES traveler,
    ciphersuite int NOT NULL DEFAULT 1 CHECK (ciphersuite = 1),
    epoch bigint NOT NULL DEFAULT 0 CHECK (epoch >= 0),
    tree_hash text NOT NULL,
    data_epoch bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS mls_group_by_dream ON mls_group(dream_id, owner_id);

-- Tracks authorized devices and S1.9 history window scope bound to exact MLS epochs.
CREATE TABLE IF NOT EXISTS mls_group_member (
    group_id uuid NOT NULL REFERENCES mls_group ON DELETE CASCADE,
    traveler_id uuid NOT NULL REFERENCES traveler,
    device_id uuid NOT NULL REFERENCES device_identity,
    role text NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'admin', 'member')),
    history_mode text NOT NULL DEFAULT 'after_join'
        CHECK (history_mode IN ('after_join', 'current_snapshot', 'approved_history')),
    joined_epoch bigint NOT NULL CHECK (joined_epoch >= 0),
    removed_epoch bigint CHECK (removed_epoch IS NULL OR removed_epoch > joined_epoch),
    PRIMARY KEY (group_id, device_id)
);
CREATE INDEX IF NOT EXISTS mls_member_by_device ON mls_group_member(device_id, group_id)
    WHERE removed_epoch IS NULL;

-- Authoritative linearizable Commit log: PRIMARY KEY (group_id, epoch) enforces
-- strict monotonic ordering and prevents split-brain TreeKEM forks.
CREATE TABLE IF NOT EXISTS mls_commit_log (
    group_id uuid NOT NULL REFERENCES mls_group ON DELETE CASCADE,
    epoch bigint NOT NULL CHECK (epoch > 0),
    actor_device uuid NOT NULL REFERENCES device_identity,
    commit_bytes bytea NOT NULL CHECK (octet_length(commit_bytes) BETWEEN 32 AND 262144),
    tree_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (group_id, epoch)
);

CREATE TABLE IF NOT EXISTS mls_welcome (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    group_id uuid NOT NULL REFERENCES mls_group ON DELETE CASCADE,
    epoch bigint NOT NULL CHECK (epoch > 0),
    recipient_device uuid NOT NULL REFERENCES device_identity,
    welcome_bytes bytea NOT NULL CHECK (octet_length(welcome_bytes) BETWEEN 64 AND 262144),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    consumed_at timestamptz
);
CREATE INDEX IF NOT EXISTS mls_welcome_pending
    ON mls_welcome(recipient_device, created_at)
    WHERE consumed_at IS NULL;
CREATE INDEX IF NOT EXISTS mls_welcome_cleanup
    ON mls_welcome(consumed_at, created_at);

-- Per-privacy-object ephemeral sync keys wrapped under HOTEL_SYNC_KEY.
-- Each privacy object (one DB or one folder) has independent key versions rotated on revoke.
CREATE TABLE IF NOT EXISTS sync_object_key (
    actor uuid NOT NULL REFERENCES traveler,
    object_id uuid NOT NULL REFERENCES cloud_object(object_id) ON DELETE CASCADE,
    key_version bigint NOT NULL CHECK (key_version > 0),
    nonce_b64 text NOT NULL,
    wrapped_b64 text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    PRIMARY KEY (actor, object_id, key_version)
);
CREATE INDEX IF NOT EXISTS sync_object_key_active
    ON sync_object_key(actor, object_id, key_version DESC)
    WHERE revoked_at IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS sync_object_key_one_active
    ON sync_object_key(actor, object_id)
    WHERE revoked_at IS NULL;

-- Revoking a device invalidates its unused MLS KeyPackages immediately.
CREATE OR REPLACE FUNCTION mls_device_revoked() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state = 'revoked' AND (TG_OP = 'INSERT' OR OLD.state IS DISTINCT FROM 'revoked') THEN
        DELETE FROM mls_key_package WHERE device_id = NEW.id AND consumed_at IS NULL;
        DELETE FROM mls_welcome WHERE recipient_device = NEW.id AND consumed_at IS NULL;
    END IF;
    RETURN NEW;
END
$$;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger
        WHERE tgrelid = 'device_identity'::regclass AND tgname = 'mls_device_revoked_trg'
    ) THEN
        CREATE TRIGGER mls_device_revoked_trg
            AFTER INSERT OR UPDATE OF state ON device_identity
            FOR EACH ROW EXECUTE FUNCTION mls_device_revoked();
    END IF;
END
$$;

COMMIT;
