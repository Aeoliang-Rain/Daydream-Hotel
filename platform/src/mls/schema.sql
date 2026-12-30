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
    dream_id uuid NOT NULL REFERENCES dream,
    ciphersuite int NOT NULL CHECK (ciphersuite = 1),
    package_bytes bytea NOT NULL CHECK (octet_length(package_bytes) BETWEEN 64 AND 65536),
    digest text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '30 days',
    consumed_at timestamptz
);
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
    history_package text,
    join_kind text NOT NULL DEFAULT 'member' CHECK (join_kind IN ('member','device')),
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

-- The dream selects a mailbox route in its signed local business layer.
-- A history delivery is a new MLS application message to one device. No old
-- epoch secrets, exporter keys, device vaults or message bodies are stored.
CREATE TABLE IF NOT EXISTS mls_delivery (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id uuid NOT NULL UNIQUE,
    group_id uuid NOT NULL REFERENCES mls_group ON DELETE CASCADE,
    route text NOT NULL CHECK (route ~ '^[a-z][a-z0-9_.-]{0,63}$'),
    sender_id uuid NOT NULL REFERENCES traveler,
    sender_device uuid NOT NULL REFERENCES device_identity,
    epoch bigint NOT NULL CHECK (epoch >= 0),
    transport_group uuid NOT NULL REFERENCES mls_group ON DELETE CASCADE,
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 32 AND 65536),
    source_id uuid REFERENCES mls_delivery(id) ON DELETE CASCADE,
    target_device uuid REFERENCES device_identity,
    target_joined_epoch bigint,
    history_package text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (
        (source_id IS NULL AND target_device IS NULL AND group_id=transport_group
         AND target_joined_epoch IS NULL AND history_package IS NULL)
        OR
        (source_id IS NOT NULL AND target_device IS NOT NULL AND group_id<>transport_group
         AND target_joined_epoch IS NOT NULL AND history_package IS NOT NULL)
    ),
    UNIQUE(source_id,target_device,target_joined_epoch),
    UNIQUE(seq,group_id,sender_device,id)
);
CREATE INDEX IF NOT EXISTS mls_delivery_route ON mls_delivery(group_id,route,seq);
CREATE INDEX IF NOT EXISTS mls_delivery_by_sender ON mls_delivery(sender_id,group_id);

-- Managed conversations use the same MLS packets. Journal entries hold
-- only a stable reference, keeping message and file rollback decisions paired.
CREATE TABLE IF NOT EXISTS secure_message(
    n bigint PRIMARY KEY, room uuid NOT NULL REFERENCES secure_room,
    sender uuid NOT NULL, message_id uuid NOT NULL UNIQUE,
    ledger_key text UNIQUE NOT NULL CHECK(ledger_key='@sealed/'||message_id::text),
    retracted boolean NOT NULL DEFAULT false,
    FOREIGN KEY(n,room,sender,message_id) REFERENCES mls_delivery(seq,group_id,sender_device,id),
    UNIQUE(n,room,sender)
);
CREATE INDEX IF NOT EXISTS secure_timeline ON secure_message(room,n);
CREATE TABLE IF NOT EXISTS secure_media(
    file_id uuid PRIMARY KEY REFERENCES attachment, room uuid NOT NULL REFERENCES secure_room,
    sender uuid NOT NULL REFERENCES device_identity, message bigint UNIQUE,
    FOREIGN KEY(message,room,sender) REFERENCES secure_message(n,room,sender)
);

-- Check present membership as well as presence in the actual delivery epoch.
-- Recovery needs the eligibility projection even when the current journal
-- reference is absent. No view grants a purpose ticket or exposes content.
CREATE OR REPLACE VIEW secure_delivery_reader AS
 SELECT sm.n,sm.room,rd.device,m.account,rd.joined_epoch
 FROM secure_message sm
 JOIN secure_room r ON r.id=sm.room
 JOIN hotel_instance h ON h.epoch=r.data_epoch
 JOIN mls_group g ON g.id=r.id AND g.data_epoch=r.data_epoch
   AND g.dream_id=r.dream AND g.owner_id=r.owner
 JOIN mls_delivery d ON d.seq=sm.n AND d.route='room' AND d.source_id IS NULL
   AND d.epoch<=g.epoch
 JOIN secure_member m ON m.room=r.id AND m.admitted AND sm.n>m.since
 JOIN recovery_active_member active ON active.dream=r.dream AND active.account=m.account
 JOIN mls_group_member mm ON mm.group_id=g.id AND mm.traveler_id=m.account
   AND mm.removed_epoch IS NULL AND mm.joined_epoch<=d.epoch
 JOIN secure_room_device rd ON rd.room=r.id AND rd.device=mm.device_id
   AND rd.joined_epoch=mm.joined_epoch
 JOIN device_identity dev ON dev.id=rd.device AND dev.traveler_id=m.account AND dev.state='trusted';
CREATE OR REPLACE VIEW secure_live_reader AS
 SELECT e.n,e.room,e.device,e.account
 FROM secure_delivery_reader e
 JOIN secure_message sm ON sm.n=e.n AND NOT sm.retracted
 JOIN secure_room r ON r.id=e.room
 JOIN device_identity sender ON sender.id=sm.sender AND sender.state='trusted'
 JOIN live_record_size l ON l.traveler_id=sender.traveler_id AND l.dream_id=r.dream AND l.k=sm.ledger_key;

-- A data rewind restores journal references, never MLS key epochs, device
-- membership or a ticket. Ordinary rollback, studio import and full transfer
-- share this rule. Advance only groups valid immediately before the change.
-- An independent group has no journal entry to rewind. A managed conversation
-- must additionally match its room, creator and previous data generation.
CREATE OR REPLACE FUNCTION secure_room_generation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM secure_consent;
    IF NEW.epoch = OLD.epoch+1 THEN
        WITH current_rooms AS MATERIALIZED (
            SELECT r.id FROM secure_room r LEFT JOIN mls_group g ON g.id=r.id
            WHERE r.data_epoch=OLD.epoch AND (g.id IS NULL OR
             (g.dream_id=r.dream AND g.owner_id=r.owner AND g.data_epoch=OLD.epoch))
        ), advanced AS (
            UPDATE mls_group g SET data_epoch=NEW.epoch
            WHERE g.data_epoch=OLD.epoch AND (
                g.id IN (SELECT id FROM current_rooms) OR
                NOT EXISTS (SELECT FROM secure_room r WHERE r.id=g.id)
            )
        )
        UPDATE secure_room SET data_epoch=NEW.epoch WHERE id IN (SELECT id FROM current_rooms);
    END IF;
    RETURN NEW;
END
$$;
CREATE OR REPLACE TRIGGER secure_room_generation
    AFTER UPDATE OF epoch ON hotel_instance FOR EACH ROW
    WHEN (OLD.epoch IS DISTINCT FROM NEW.epoch) EXECUTE FUNCTION secure_room_generation();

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

-- Charge opaque ciphertext once, regardless of recipient count. Administrative
-- withdrawal or a rewind hiding the journal entry removes its logical charge.
CREATE OR REPLACE VIEW billed_size AS
 SELECT traveler_id,dream_id,bytes FROM core_billed_size
 UNION ALL
 SELECT d.sender_id,g.dream_id,octet_length(d.ciphertext)
 FROM mls_delivery d JOIN mls_group g ON g.id=d.group_id
 LEFT JOIN secure_message sm ON sm.n=d.seq
 WHERE sm.n IS NULL OR (NOT sm.retracted AND EXISTS (
   SELECT 1 FROM live_record_size l WHERE l.traveler_id=d.sender_id
     AND l.dream_id=g.dream_id AND l.k=sm.ledger_key));

COMMIT;
