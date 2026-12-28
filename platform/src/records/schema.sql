BEGIN;
SELECT pg_advisory_xact_lock(208000);

-- A database schema belongs to one dream and one declared resource. Edition
-- aliases are only valid for the same persisted data and access contract.
CREATE TABLE IF NOT EXISTS managed_contract (
    dream uuid NOT NULL REFERENCES dream,
    resource text NOT NULL,
    shape text NOT NULL,
    modes text[] NOT NULL,
    tables jsonb NOT NULL,
    PRIMARY KEY (dream, resource)
);
CREATE TABLE IF NOT EXISTS managed_query (
    dream uuid NOT NULL,
    resource text NOT NULL,
    name text NOT NULL,
    version bigint NOT NULL CHECK(version > 0),
    fingerprint text NOT NULL,
    PRIMARY KEY (dream, resource, name, version),
    FOREIGN KEY (dream, resource) REFERENCES managed_contract
);
CREATE TABLE IF NOT EXISTS managed_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    modes text[] NOT NULL DEFAULT ARRAY['strict','mixed','free']::text[],
    subscriptions int NOT NULL DEFAULT 8 CHECK (subscriptions BETWEEN 0 AND 128),
    interval_ms int NOT NULL DEFAULT 1000 CHECK (interval_ms BETWEEN 250 AND 60000),
    per_minute int NOT NULL DEFAULT 1200 CHECK (per_minute BETWEEN 0 AND 100000),
    revision bigint NOT NULL DEFAULT 0
);
INSERT INTO managed_policy DEFAULT VALUES ON CONFLICT DO NOTHING;

-- Only metadata here. The payload and its replica are in record_blob, and
-- checkpoint restore appends journal revisions without restoring old grants.
CREATE TABLE IF NOT EXISTS managed_item (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    dream uuid NOT NULL,
    resource text NOT NULL,
    collection text NOT NULL,
    owner uuid NOT NULL REFERENCES traveler,
    ledger text NOT NULL UNIQUE,
    alias text,
    readers uuid[] NOT NULL DEFAULT '{}',
    writers uuid[] NOT NULL DEFAULT '{}',
    grant_version bigint NOT NULL DEFAULT 0,
    CHECK (writers <@ readers),
    CHECK ((alias IS NULL) = (collection <> '')),
    FOREIGN KEY (dream, resource) REFERENCES managed_contract
);
CREATE INDEX IF NOT EXISTS managed_lookup ON managed_item (dream,resource,collection,id);
CREATE INDEX IF NOT EXISTS managed_owner ON managed_item (dream,resource,collection,owner,id);
CREATE INDEX IF NOT EXISTS managed_readers_gin ON managed_item USING GIN (readers);
CREATE UNIQUE INDEX IF NOT EXISTS managed_alias ON managed_item (dream,resource,owner,alias) WHERE collection='';
CREATE TABLE IF NOT EXISTS managed_receipt (
    actor uuid NOT NULL REFERENCES traveler,
    dream uuid NOT NULL REFERENCES dream,
    request uuid NOT NULL,
    fingerprint text NOT NULL,
    result jsonb NOT NULL,
    PRIMARY KEY (actor, dream, request)
);
CREATE TABLE IF NOT EXISTS managed_meter (
    actor uuid NOT NULL REFERENCES traveler,
    dream uuid NOT NULL REFERENCES dream,
    minute bigint NOT NULL,
    units int NOT NULL,
    PRIMARY KEY (actor,dream)
);

-- A cursor contains only the last delivered opaque row versions. No
-- predicates, credentials or payloads are copied to the subscription table.
CREATE TABLE IF NOT EXISTS managed_subscription (
    cursor_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    actor uuid NOT NULL REFERENCES traveler,
    dream uuid NOT NULL REFERENCES dream,
    scope text NOT NULL,
    generation bigint NOT NULL,
    known jsonb NOT NULL,
    touched timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE managed_subscription ADD COLUMN IF NOT EXISTS binding text NOT NULL DEFAULT '';
ALTER TABLE managed_subscription ADD COLUMN IF NOT EXISTS stream_id uuid;
CREATE UNIQUE INDEX IF NOT EXISTS managed_stream_id ON managed_subscription(actor,dream,binding,stream_id)
    WHERE stream_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS managed_streams ON managed_subscription (actor,dream,touched);
-- Protocol 4 read/write consents may coexist for a compatible library
-- edition, but they cannot authorize a protocol 5 package or its UI.
CREATE OR REPLACE VIEW current_dream_grant AS
    SELECT g.traveler_id, g.dream_id, g.cap FROM grants_v2 g
    WHERE g.cap NOT IN ('read','write') OR NOT EXISTS (
        SELECT 1 FROM dream d JOIN edition e ON e.dream_id=d.id AND e.digest=d.current_digest
        WHERE d.id=g.dream_id AND e.sdk=5
    )
    UNION
    SELECT g.traveler_id, g.dream_id, g.cap FROM program_grant g
      JOIN dream d ON d.id=g.dream_id AND d.current_digest=g.package;
-- Grants never travel back in time with journal contents. An empty policy
-- is a tombstone, so a stale owner confirmation cannot resurrect a grant.
CREATE TABLE IF NOT EXISTS managed_file_permission (
    file_id uuid PRIMARY KEY REFERENCES attachment ON DELETE CASCADE,
    revision bigint NOT NULL CHECK (revision > 0),
    independent uuid[] NOT NULL CHECK (cardinality(independent)<=32),
    linked uuid REFERENCES managed_item,
    ceiling uuid[] NOT NULL CHECK (cardinality(ceiling)<=32 AND
                                  (linked IS NOT NULL OR cardinality(ceiling)=0))
);
CREATE INDEX IF NOT EXISTS managed_link ON managed_file_permission(linked) WHERE linked IS NOT NULL;
CREATE OR REPLACE FUNCTION drop_deleted_links() RETURNS trigger LANGUAGE plpgsql AS $links$
BEGIN
  IF NEW.k LIKE '@file/%' THEN
    UPDATE managed_file_permission p SET linked=NULL,ceiling='{}',independent='{}',revision=revision+1
      FROM attachment a WHERE a.id=p.file_id AND a.ledger_key=NEW.k
       AND a.traveler_id=NEW.traveler_id AND a.dream_id=NEW.dream_id;
  ELSE
    UPDATE managed_file_permission p SET linked=NULL,ceiling='{}',revision=revision+1
      FROM managed_item i WHERE i.id=p.linked AND i.ledger=NEW.k
       AND i.owner=NEW.traveler_id AND i.dream=NEW.dream_id;
  END IF;
  RETURN NEW;
END $links$;
DROP TRIGGER IF EXISTS zz_deleted_links ON journal;
CREATE TRIGGER zz_deleted_links AFTER INSERT ON journal FOR EACH ROW WHEN (NEW.digest IS NULL)
 EXECUTE FUNCTION drop_deleted_links();
CREATE OR REPLACE FUNCTION drop_member_links() RETURNS trigger LANGUAGE plpgsql AS $links$
DECLARE recipient uuid;
BEGIN
  SELECT member INTO recipient FROM app_member WHERE dream=OLD.dream_id AND account=OLD.traveler_id;
  -- Opening a dream again must not resurrect old record shares, including
  -- invitations previously received by a member whose local ID is unchanged.
  UPDATE managed_item SET grant_version=grant_version+1,
    readers=CASE WHEN owner=OLD.traveler_id THEN '{}' ELSE array_remove(readers,recipient) END,
    writers=CASE WHEN owner=OLD.traveler_id THEN '{}' ELSE array_remove(writers,recipient) END
    WHERE dream=OLD.dream_id AND cardinality(readers)>0
      AND (owner=OLD.traveler_id OR recipient=ANY(readers));
  UPDATE managed_file_permission p SET revision=revision+1,
    linked=CASE WHEN a.traveler_id=OLD.traveler_id THEN NULL ELSE linked END,
    ceiling=CASE WHEN a.traveler_id=OLD.traveler_id THEN '{}' ELSE array_remove(ceiling,recipient) END,
    independent=CASE WHEN a.traveler_id=OLD.traveler_id THEN '{}' ELSE array_remove(independent,recipient) END
  FROM attachment a WHERE a.dream_id=OLD.dream_id AND a.id=p.file_id
    AND (a.traveler_id=OLD.traveler_id OR recipient=ANY(p.independent) OR recipient=ANY(p.ceiling));
  RETURN OLD;
END $links$;
DROP TRIGGER IF EXISTS deleted_member_links ON grants_v2;
CREATE TRIGGER deleted_member_links AFTER DELETE ON grants_v2 FOR EACH ROW WHEN (OLD.cap='open')
 EXECUTE FUNCTION drop_member_links();
COMMIT;
