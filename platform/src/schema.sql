BEGIN;
SELECT pg_advisory_xact_lock(208000);
CREATE TABLE IF NOT EXISTS hotel_instance(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 id uuid NOT NULL UNIQUE, epoch bigint NOT NULL DEFAULT 1, schema_version int NOT NULL DEFAULT 1
);
ALTER TABLE hotel_instance ADD COLUMN IF NOT EXISTS login_modes text[] NOT NULL DEFAULT ARRAY['external']::text[];
ALTER TABLE hotel_instance ADD COLUMN IF NOT EXISTS protocol_rules jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE hotel_instance ADD COLUMN IF NOT EXISTS offline_days integer NOT NULL DEFAULT 7 CHECK(offline_days BETWEEN -1 AND 3650);
ALTER TABLE hotel_instance ADD COLUMN IF NOT EXISTS offline_revision bigint NOT NULL DEFAULT 0;
ALTER TABLE hotel_instance ADD COLUMN IF NOT EXISTS vault_rule jsonb NOT NULL DEFAULT '{"mode":"timed"}';
ALTER TABLE hotel_instance ADD COLUMN IF NOT EXISTS vault_revision bigint NOT NULL DEFAULT 0;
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
ALTER TABLE dream ADD COLUMN IF NOT EXISTS origin jsonb;
CREATE UNIQUE INDEX IF NOT EXISTS dream_origin_identity ON dream
 ((origin->>'instanceId'),(origin->>'immutableUpstreamAppId')) WHERE origin IS NOT NULL;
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
CREATE INDEX IF NOT EXISTS journal_dream_change ON journal(dream_id,change_id DESC);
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
CREATE INDEX IF NOT EXISTS event_log_action_n ON event_log(action, n DESC);
CREATE INDEX IF NOT EXISTS device_trust_event_actor ON event_log((detail->>'user'), n DESC)
 WHERE action IN ('enroll','approve','revoke','requestRecovery','adminDeviceRecovery','ownerDeviceRecovery');
CREATE TABLE IF NOT EXISTS grants_v2(
 traveler_id uuid REFERENCES traveler, dream_id uuid REFERENCES dream,
 cap text NOT NULL CHECK(cap IN ('open','fileUpload','fileDelete')),
 PRIMARY KEY(traveler_id,dream_id,cap)
);
CREATE TABLE IF NOT EXISTS program_grant(
 traveler_id uuid REFERENCES traveler, dream_id uuid REFERENCES dream,
 package text NOT NULL, cap text NOT NULL, granted timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(traveler_id,dream_id,package,cap),
 FOREIGN KEY(dream_id,package) REFERENCES edition(dream_id,digest)
);
-- Only explicit persistent approvals survive publication. A complete
-- localCompute grant is materialized in program_grant for the exact edition.
CREATE TABLE IF NOT EXISTS program_module_grant(
 traveler_id uuid REFERENCES traveler, dream_id uuid REFERENCES dream,
 package text NOT NULL, module text NOT NULL, granted timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(traveler_id,dream_id,package,module),
 FOREIGN KEY(dream_id,package) REFERENCES edition(dream_id,digest)
);
-- One ticket per login and dream. Pending tickets can only authorize a real
-- online open. Active tickets never become saved capabilities or offline proof.
CREATE TABLE IF NOT EXISTS program_run_grant(
 traveler_id uuid REFERENCES traveler,dream_id uuid REFERENCES dream,
 login uuid NOT NULL, package text NOT NULL, epoch bigint NOT NULL,
 run_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
 required text[] NOT NULL,
 caps text[] NOT NULL CHECK(cardinality(caps)>0 AND caps <@ ARRAY['localCompute','localState']::text[]),
 active boolean NOT NULL DEFAULT false,
 pending_until timestamptz NOT NULL DEFAULT now()+interval '2 minutes',
 expires timestamptz NOT NULL,
 PRIMARY KEY(traveler_id,dream_id,login),
 FOREIGN KEY(dream_id,package) REFERENCES edition(dream_id,digest)
);
CREATE INDEX IF NOT EXISTS program_run_expiry ON program_run_grant(expires);
ALTER TABLE edition ADD COLUMN IF NOT EXISTS signature bytea;
ALTER TABLE edition ADD COLUMN IF NOT EXISTS operator_hold boolean NOT NULL DEFAULT false;
ALTER TABLE build_job ADD COLUMN IF NOT EXISTS claimed timestamptz;
-- A logical build can be retried. Never honor a receipt from an earlier run.
ALTER TABLE build_job ADD COLUMN IF NOT EXISTS run_id uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE build_job ADD COLUMN IF NOT EXISTS attempt integer NOT NULL DEFAULT 0;
ALTER TABLE build_job ADD COLUMN IF NOT EXISTS binding text;
ALTER TABLE build_job ADD COLUMN IF NOT EXISTS lease text;
ALTER TABLE build_job ADD COLUMN IF NOT EXISTS phase text;
ALTER TABLE build_job ADD COLUMN IF NOT EXISTS finished timestamptz;
ALTER TABLE build_job ADD COLUMN IF NOT EXISTS build_recipe jsonb;
ALTER TABLE build_job ADD COLUMN IF NOT EXISTS build_failure text;
ALTER TABLE hotel_instance ADD COLUMN IF NOT EXISTS allow_wasm boolean NOT NULL DEFAULT true;
ALTER TABLE hotel_instance ADD COLUMN IF NOT EXISTS allow_rust boolean NOT NULL DEFAULT false;
ALTER TABLE hotel_instance ADD COLUMN IF NOT EXISTS build_revision bigint NOT NULL DEFAULT 1;
ALTER TABLE hotel_instance ADD COLUMN IF NOT EXISTS rust_seen timestamptz;
-- Jobs queued before attempt credentials existed require a new authorization.
UPDATE build_job SET status='blocked',finished=clock_timestamp(),claimed=NULL
 WHERE status IN ('queued','building') AND binding IS NULL;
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
ALTER TABLE hotel_instance ADD COLUMN IF NOT EXISTS policy_revision bigint NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS app_member(
 dream uuid NOT NULL REFERENCES dream, account uuid NOT NULL REFERENCES traveler,
 member uuid UNIQUE NOT NULL DEFAULT gen_random_uuid(), PRIMARY KEY (dream,account)
);
INSERT INTO app_member(dream,account) SELECT dream_id,traveler_id FROM activity ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS sdk_policy(
 dream uuid REFERENCES dream, cap text NOT NULL, mode text NOT NULL CHECK(mode IN ('disabled','specified','approval','open')),
 rules jsonb NOT NULL, UNIQUE NULLS NOT DISTINCT (dream,cap)
);
CREATE TABLE IF NOT EXISTS sdk_access(
 cap text NOT NULL, target uuid NOT NULL, status text NOT NULL CHECK(status IN ('specified','pending','approved','rejected','revoked')),
 reason text NOT NULL, actor uuid NOT NULL REFERENCES traveler, changed timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(cap,target)
);
CREATE TABLE IF NOT EXISTS sdk_membership(
 dream uuid REFERENCES dream, person uuid NOT NULL, roles uuid[] NOT NULL, groups uuid[] NOT NULL,
 UNIQUE NULLS NOT DISTINCT (dream,person)
);
CREATE TABLE IF NOT EXISTS record_limits(
 scope text NOT NULL CHECK(scope IN ('instance','person','dream','member')), target uuid,
 CHECK(scope<>'instance' OR target IS NULL), CHECK(scope<>'member' OR target IS NOT NULL),
 bytes bigint NOT NULL CHECK(bytes>=0), item int NOT NULL CHECK(item BETWEEN 0 AND 65536),
 UNIQUE NULLS NOT DISTINCT(scope,target)
);
CREATE TABLE IF NOT EXISTS live_record_size(
 traveler_id uuid NOT NULL REFERENCES traveler, dream_id uuid NOT NULL REFERENCES dream,
 k text NOT NULL, bytes int NOT NULL, PRIMARY KEY(traveler_id,dream_id,k)
);
-- Keep the dream quota scan narrow. The unfiltered index can turn each
-- three-key removal into a scan of every live record for one traveler.
DO $upgrade$
DECLARE ns name := current_schema();
BEGIN
 IF EXISTS (
   SELECT FROM pg_index WHERE indrelid='live_record_size'::regclass
    AND indexrelid=to_regclass(format('%I.size_by_dream',ns))
    AND NOT indisunique AND NOT indisclustered
    AND pg_get_indexdef(indexrelid)=format(
      'CREATE INDEX size_by_dream ON %I.live_record_size USING btree (dream_id, traveler_id) INCLUDE (bytes)',ns)
 ) THEN
   EXECUTE format('DROP INDEX %I.size_by_dream',ns);
 END IF;
END $upgrade$;
CREATE INDEX IF NOT EXISTS size_by_dream ON live_record_size(dream_id,traveler_id)
 INCLUDE(bytes) WHERE k NOT LIKE '@file/%';
CREATE OR REPLACE FUNCTION update_live_record_size() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.digest IS NULL THEN
   DELETE FROM live_record_size WHERE traveler_id=NEW.traveler_id AND dream_id=NEW.dream_id AND k=NEW.k;
 ELSE
   INSERT INTO live_record_size SELECT NEW.traveler_id,NEW.dream_id,NEW.k,octet_length(payload) FROM record_blob WHERE digest=NEW.digest
   ON CONFLICT(traveler_id,dream_id,k) DO UPDATE SET bytes=excluded.bytes;
 END IF;
 RETURN NEW;
END
$$;
DO $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid='journal'::regclass AND tgname='journal_sizes') THEN
   LOCK journal IN SHARE ROW EXCLUSIVE MODE;
   INSERT INTO live_record_size SELECT traveler_id,dream_id,k,octet_length(payload)
    FROM (SELECT DISTINCT ON (traveler_id,dream_id,k) traveler_id,dream_id,k,digest FROM journal
    ORDER BY traveler_id,dream_id,k,change_id DESC) j JOIN record_blob USING(digest);
   CREATE TRIGGER journal_sizes AFTER INSERT ON journal FOR EACH ROW EXECUTE FUNCTION update_live_record_size();
 END IF;
END
$$;
-- File headers and chunks are immutable once committed. A journal entry
-- controls visibility and reuses the record recovery checkpoint boundary.
CREATE TABLE IF NOT EXISTS attachment(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 traveler_id uuid NOT NULL REFERENCES traveler, dream_id uuid NOT NULL REFERENCES dream,
 request_id uuid NOT NULL, ledger_key text GENERATED ALWAYS AS ('@file/' || id::text) STORED,
 bytes int NOT NULL CHECK(bytes BETWEEN 1 AND 1073741824), kind text NOT NULL, name text NOT NULL,
 epoch bigint NOT NULL, expected text NOT NULL,
 created timestamptz NOT NULL DEFAULT now(), expires timestamptz NOT NULL DEFAULT now()+interval '24 hours',
 committed timestamptz, cancelled boolean NOT NULL DEFAULT false, UNIQUE(traveler_id,dream_id,request_id)
);
CREATE INDEX IF NOT EXISTS attachment_billing ON attachment(dream_id,traveler_id,expires) WHERE committed IS NULL AND NOT cancelled;
CREATE INDEX IF NOT EXISTS attachment_active_uploads ON attachment(traveler_id,epoch,expires) WHERE committed IS NULL AND NOT cancelled;
CREATE INDEX IF NOT EXISTS attachment_uncommitted_expires ON attachment(expires) WHERE committed IS NULL AND NOT cancelled;
CREATE UNIQUE INDEX IF NOT EXISTS attachment_by_key ON attachment(ledger_key);
CREATE TABLE IF NOT EXISTS attachment_chunk(
 file_id uuid REFERENCES attachment, part int NOT NULL CHECK(part BETWEEN -1 AND 2047),
 hash text NOT NULL, object_key text NOT NULL, bytes int NOT NULL CHECK(bytes BETWEEN 1 AND 524288),
 PRIMARY KEY(file_id,part)
);
CREATE INDEX IF NOT EXISTS chunk_refs ON attachment_chunk(object_key);
CREATE TABLE IF NOT EXISTS upload_consent(
 traveler_id uuid REFERENCES traveler, dream_id uuid REFERENCES dream, request_id uuid,
 expires timestamptz NOT NULL DEFAULT now()+interval '1 hour', PRIMARY KEY(traveler_id,dream_id,request_id)
);
-- A one-time transfer must never cross a login or a recovery boundary.
-- Old, unbound consents cannot be attributed to an active user decision.
ALTER TABLE upload_consent ADD COLUMN IF NOT EXISTS login_session uuid;
ALTER TABLE upload_consent ADD COLUMN IF NOT EXISTS folder_id uuid;
ALTER TABLE upload_consent ADD COLUMN IF NOT EXISTS metadata text;
ALTER TABLE upload_consent ADD COLUMN IF NOT EXISTS epoch bigint;
DELETE FROM upload_consent WHERE login_session IS NULL OR metadata IS NULL OR epoch IS NULL;
ALTER TABLE upload_consent ALTER COLUMN login_session SET NOT NULL;
ALTER TABLE upload_consent ALTER COLUMN metadata SET NOT NULL;
ALTER TABLE upload_consent ALTER COLUMN epoch SET NOT NULL;
CREATE INDEX IF NOT EXISTS upload_consent_expiry ON upload_consent(expires);
CREATE OR REPLACE VIEW visible_attachment AS
 SELECT a.* FROM attachment a JOIN live_record_size l ON l.traveler_id=a.traveler_id
  AND l.dream_id=a.dream_id AND l.k=a.ledger_key WHERE a.committed IS NOT NULL;
-- The final billed_size union also needs the delivery tables installed by mls/schema.sql.
CREATE OR REPLACE VIEW core_billed_size AS
 -- The room journal only holds a reference. Bill its live MLS payload below,
 -- keeping encrypted storage records in the ordinary record budget.
 SELECT traveler_id,dream_id,bytes FROM live_record_size
 WHERE k NOT LIKE '@file/%' AND (k NOT LIKE '@sealed/%' OR k LIKE '@sealed/storage/%')
 UNION ALL SELECT traveler_id,dream_id,bytes FROM visible_attachment
 UNION ALL SELECT traveler_id,dream_id,bytes FROM attachment WHERE committed IS NULL
  AND NOT cancelled AND expires>now() AND epoch=(SELECT epoch FROM hotel_instance);
-- A new generation prevents a late S3 DELETE from affecting reuploads.
CREATE TABLE IF NOT EXISTS chunk_generation(
 base_key text PRIMARY KEY CHECK(length(base_key)=64), nonce uuid NOT NULL
);
CREATE TABLE IF NOT EXISTS removal_review(
 actor uuid PRIMARY KEY REFERENCES traveler, token_hash text NOT NULL, plan_hash text NOT NULL,
 expires timestamptz NOT NULL
);
-- Durable intent for I/O performed between authorization and publication.
-- One bounded reservation per upload part, including the generated thumbnail.
CREATE TABLE IF NOT EXISTS chunk_staging(
 file_id uuid NOT NULL, part int NOT NULL, base_key text NOT NULL,
 object_key text NOT NULL, hash text NOT NULL, bytes int NOT NULL CHECK(bytes BETWEEN 1 AND 524288),
 target text NOT NULL, expires timestamptz NOT NULL,
 PRIMARY KEY(file_id,part)
);
CREATE INDEX IF NOT EXISTS chunk_staging_expiry ON chunk_staging(target,expires);
CREATE INDEX IF NOT EXISTS chunk_staging_object ON chunk_staging(object_key);
CREATE TABLE IF NOT EXISTS chunk_retirement(
 object_key text PRIMARY KEY, hash text NOT NULL, bytes int NOT NULL,
 target text NOT NULL, batch uuid NOT NULL, actor uuid REFERENCES traveler,
 queued timestamptz DEFAULT clock_timestamp() NOT NULL,
 retry timestamptz DEFAULT clock_timestamp() NOT NULL, failures int NOT NULL DEFAULT 0,
 problem text
);
CREATE INDEX IF NOT EXISTS removal_retry ON chunk_retirement(target,retry);
CREATE INDEX IF NOT EXISTS checkpoint_bounds ON checkpoint(boundary);
-- A reference survives if its journal interval contains any retained point.
-- Conservatively keep even erased history until its last protected point expires.
CREATE OR REPLACE VIEW attachment_protection AS
 SELECT a.id, a.committed IS NULL AS staging, a.cancelled, a.expires, a.bytes,
  CASE WHEN a.committed IS NULL THEN
    CASE WHEN a.cancelled OR a.expires<=now() THEN 'expired' ELSE 'upload' END
   WHEN l.k IS NOT NULL OR j.digest IS NOT NULL THEN 'live'
   WHEN j.change_id IS NULL THEN 'unknown'
   WHEN p.id IS NOT NULL THEN 'protected' ELSE 'unreferenced' END AS reason,
  p.id AS point, p.locked, p.captured
 FROM attachment a LEFT JOIN live_record_size l
  ON l.traveler_id=a.traveler_id AND l.dream_id=a.dream_id AND l.k=a.ledger_key
 LEFT JOIN LATERAL (
   SELECT change_id,digest FROM journal WHERE traveler_id=a.traveler_id AND dream_id=a.dream_id
   AND k=a.ledger_key ORDER BY change_id DESC LIMIT 1
 ) j ON a.committed IS NOT NULL
 LEFT JOIN LATERAL (
   SELECT c.id,c.locked,c.captured FROM (
    SELECT change_id,digest,lead(change_id) OVER (ORDER BY change_id) AS until_change
    FROM journal WHERE traveler_id=a.traveler_id AND dream_id=a.dream_id AND k=a.ledger_key
   ) h JOIN checkpoint c ON h.change_id<=c.boundary AND (h.until_change IS NULL OR h.until_change>c.boundary)
   WHERE h.digest IS NOT NULL ORDER BY c.locked DESC,c.captured DESC,c.id LIMIT 1
 ) p ON a.committed IS NOT NULL AND l.k IS NULL AND j.digest IS NULL;

-- A stripe protects up to eight distinct objects. Bind parity to the scope,
-- lengths and hashes. Data is never read from this table by clients.
CREATE TABLE IF NOT EXISTS repair_stripe (
  stripe text PRIMARY KEY, checksum text NOT NULL, payload bytea NOT NULL
);
CREATE TABLE IF NOT EXISTS repair_link (
  file_id uuid REFERENCES attachment, stripe text REFERENCES repair_stripe,
  PRIMARY KEY(file_id,stripe)
);
CREATE INDEX IF NOT EXISTS stripe_references ON repair_link(stripe);
CREATE TABLE IF NOT EXISTS quarantine (
  old_object text PRIMARY KEY, created timestamptz NOT NULL DEFAULT clock_timestamp(),
  file_id uuid REFERENCES attachment, checksum text NOT NULL, replacement text NOT NULL
);
-- Restore the directory from either independent seal, never from a corrupt pointer.
CREATE TABLE IF NOT EXISTS checkpoint_seal (
  point uuid PRIMARY KEY, document jsonb NOT NULL, checksum text NOT NULL
);
CREATE TABLE IF NOT EXISTS checkpoint_mirror (LIKE checkpoint_seal INCLUDING ALL);
CREATE TABLE IF NOT EXISTS checkpoint_health (
  point uuid PRIMARY KEY, checked timestamptz NOT NULL DEFAULT clock_timestamp(),
  problem text, repaired bigint NOT NULL DEFAULT 0
);
-- Resumable chunked checkpoint verification jobs (prevents 25s HTTP 408 on 100 GiB DR).
CREATE TABLE IF NOT EXISTS verify_job (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  point uuid NOT NULL,
  actor uuid REFERENCES traveler,
  status text NOT NULL CHECK (status IN ('queued','running','completed','failed','cancelled')),
  cutoff bigint,
  last_user uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
  last_app uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
  last_key text NOT NULL DEFAULT '',
  checked bigint NOT NULL DEFAULT 0,
  repairs bigint NOT NULL DEFAULT 0,
  problem text,
  started timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated timestamptz NOT NULL DEFAULT clock_timestamp(),
  finished timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS verify_job_active_point
  ON verify_job(point) WHERE status IN ('queued','running');
CREATE INDEX IF NOT EXISTS verify_job_queue
  ON verify_job(started ASC) WHERE status IN ('queued','running');
CREATE TABLE IF NOT EXISTS damaged_material (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  found timestamptz NOT NULL DEFAULT clock_timestamp(),
  source text NOT NULL, label text NOT NULL, content bytea NOT NULL
);
-- Policy changes fence pending, building and unpublished private revisions.
CREATE TABLE IF NOT EXISTS forge_policy(
  instance uuid NOT NULL REFERENCES hotel_instance(id),
  service uuid NOT NULL,
  mode text NOT NULL DEFAULT 'request' CHECK(mode IN ('allow','deny','request')),
  generation bigint NOT NULL DEFAULT 1,
  PRIMARY KEY(instance,service)
);
CREATE TABLE IF NOT EXISTS forge_permission(
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  instance uuid NOT NULL, service uuid NOT NULL, generation bigint NOT NULL,
  repository bigint NOT NULL CHECK(repository>0), dream uuid NOT NULL REFERENCES dream,
  requested_by uuid NOT NULL REFERENCES traveler, requested timestamptz NOT NULL DEFAULT now(),
  revision text NOT NULL, version text NOT NULL, snapshot text NOT NULL,
  scope text CHECK(scope IN ('once','until','ongoing')),
  expires timestamptz, decided_by uuid REFERENCES traveler, decided timestamptz,
  status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected','revoked','used')),
  used_digest text, used_at timestamptz,
  FOREIGN KEY (instance,service) REFERENCES forge_policy(instance,service),
  CHECK ((scope IS NOT DISTINCT FROM 'until') = (expires IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS forge_pending ON forge_permission(instance,service,generation,dream,repository,revision) WHERE status='pending';
CREATE INDEX IF NOT EXISTS forge_lookup ON forge_permission(instance,service,generation,dream,repository,status,requested DESC);
ALTER TABLE build_job ADD COLUMN IF NOT EXISTS source_guard jsonb;
ALTER TABLE build_job ADD COLUMN IF NOT EXISTS published boolean NOT NULL DEFAULT false;
-- PostgreSQL requires UPDATE on at least one column for SELECT FOR SHARE.
-- A constrained lock-only column avoids granting rights over accounts,
-- releases or permissions to the separate signing service.
ALTER TABLE traveler ADD COLUMN IF NOT EXISTS builder_lock boolean CHECK(builder_lock IS NULL);
ALTER TABLE dream ADD COLUMN IF NOT EXISTS builder_lock boolean CHECK(builder_lock IS NULL);
ALTER TABLE forge_policy ADD COLUMN IF NOT EXISTS builder_lock boolean CHECK(builder_lock IS NULL);
ALTER TABLE forge_permission ADD COLUMN IF NOT EXISTS builder_lock boolean CHECK(builder_lock IS NULL);
-- Only the data manifest is an input to this builder. Preserve its exact bytes
-- separately from the normalized public book package. Never return this via RPC.
CREATE TABLE IF NOT EXISTS build_source(
  job uuid PRIMARY KEY REFERENCES build_job, hash text NOT NULL,
  content bytea NOT NULL CHECK(octet_length(content)<=786432)
);
DO $upgrade$
BEGIN
 IF EXISTS (SELECT 1 FROM pg_constraint
   WHERE conrelid='build_source'::regclass AND conname='build_source_content_check'
   AND pg_get_constraintdef(oid) LIKE '%32768%') THEN
   ALTER TABLE build_source DROP CONSTRAINT build_source_content_check;
   ALTER TABLE build_source ADD CONSTRAINT build_source_content_check CHECK(octet_length(content)<=786432);
 END IF;
END $upgrade$;
-- Security state is not part of a rewindable dream or traveler journal.
ALTER TABLE traveler ADD COLUMN IF NOT EXISTS trust_revision bigint NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS device_identity(
  id uuid PRIMARY KEY, traveler_id uuid NOT NULL REFERENCES traveler,
  signing bytea NOT NULL UNIQUE CHECK(octet_length(signing)=32),
  exchange bytea NOT NULL UNIQUE CHECK(octet_length(exchange)=32),
  state text NOT NULL CHECK(state IN ('pending','trusted','revoked')),
  created timestamptz NOT NULL DEFAULT now(), changed timestamptz NOT NULL DEFAULT now(),
  CHECK(signing<>exchange)
);
CREATE INDEX IF NOT EXISTS device_roster ON device_identity(traveler_id,state,created);
CREATE TABLE IF NOT EXISTS device_challenge(
  traveler_id uuid PRIMARY KEY REFERENCES traveler, nonce uuid UNIQUE NOT NULL,
  body jsonb NOT NULL, revision bigint NOT NULL, expires timestamptz NOT NULL, operation text NOT NULL
);
CREATE TABLE IF NOT EXISTS device_recovery(
  id uuid PRIMARY KEY, traveler_id uuid NOT NULL UNIQUE REFERENCES traveler,
  device_id uuid NOT NULL REFERENCES device_identity, revision bigint NOT NULL,
  requested timestamptz NOT NULL DEFAULT now(), expires timestamptz NOT NULL
);

-- Purpose tickets are transient. Membership and device admission are not
-- journal state. A rewind cannot restore a revoked device or grant.
CREATE TABLE IF NOT EXISTS secure_reader (
 dream uuid NOT NULL, package text NOT NULL, actor uuid NOT NULL REFERENCES traveler,
 changed timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(dream,package),
 FOREIGN KEY(dream,package) REFERENCES edition(dream_id,digest)
);
INSERT INTO sdk_policy(dream,cap,mode,rules) VALUES(NULL,'e2eeExport','disabled','[]') ON CONFLICT DO NOTHING;
INSERT INTO sdk_policy(dream,cap,mode,rules) VALUES(NULL,'e2eeRead','disabled','[]') ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS secure_room(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), dream uuid NOT NULL REFERENCES dream,
 protocol integer NOT NULL DEFAULT 5, data_epoch bigint NOT NULL CHECK (data_epoch>0),
 owner uuid NOT NULL REFERENCES traveler, revision bigint NOT NULL DEFAULT 1,
 edits bigint NOT NULL DEFAULT 0, created timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS owned_rooms ON secure_room(owner,dream);
CREATE TABLE IF NOT EXISTS secure_member(
 room uuid NOT NULL REFERENCES secure_room, account uuid NOT NULL REFERENCES traveler,
 admitted boolean NOT NULL DEFAULT false, since bigint NOT NULL DEFAULT 0,
 PRIMARY KEY(room,account)
);
CREATE INDEX IF NOT EXISTS secure_memberships ON secure_member(account,room);
CREATE TABLE IF NOT EXISTS secure_consent(
 room uuid NOT NULL REFERENCES secure_room, device uuid NOT NULL REFERENCES device_identity,
 permission text NOT NULL CHECK(permission IN ('e2eeRead','e2eeSend')),
 source text NOT NULL CHECK(source <> ''),
 challenge jsonb, ticket_hash text, expires timestamptz NOT NULL,
 package text NOT NULL, generation bigint NOT NULL, policy bigint NOT NULL,
 PRIMARY KEY(room,device,permission), CHECK((challenge IS NULL)<>(ticket_hash IS NULL))
);
-- NULL until a validated MLS commit admits this exact device. Dropping and
-- re-approving a device cannot inherit a previous membership interval.
CREATE TABLE IF NOT EXISTS secure_room_device(
 room uuid NOT NULL REFERENCES secure_room,
 device uuid NOT NULL REFERENCES device_identity,
 joined_epoch bigint CHECK(joined_epoch >= 0),
 PRIMARY KEY(room,device)
);
CREATE INDEX IF NOT EXISTS secure_room_by_device ON secure_room_device(device);
-- A trusted device that loses its status must explicitly re-enroll in
-- each room. The next approval advances the roster revision under its lock.
CREATE INDEX IF NOT EXISTS secure_consent_device ON secure_consent(device);
CREATE OR REPLACE FUNCTION secure_device_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 DELETE FROM secure_consent WHERE device=NEW.id;
 DELETE FROM secure_room_device WHERE device=NEW.id;
 RETURN NEW;
END
$$;
CREATE OR REPLACE TRIGGER secure_device_change
 AFTER UPDATE OF state ON device_identity FOR EACH ROW
 WHEN (OLD.state='trusted' AND NEW.state<>'trusted') EXECUTE FUNCTION secure_device_change();
-- A reserved alias cannot grant app membership. Profile disclosure requires
-- a real launch and explicit authorization for this package digest.
CREATE TABLE IF NOT EXISTS member_card(
 dream uuid NOT NULL REFERENCES dream ON DELETE CASCADE,
 account uuid NOT NULL REFERENCES traveler ON DELETE CASCADE,
 member uuid NOT NULL UNIQUE, revision bigint NOT NULL DEFAULT 0,
 joined boolean NOT NULL DEFAULT false, edition text, nickname text, avatar text,
 PRIMARY KEY(dream,account)
);
INSERT INTO member_card(dream,account,member,joined)
 SELECT m.dream,m.account,m.member,EXISTS(
  SELECT FROM grants_v2 g WHERE g.dream_id=m.dream AND g.traveler_id=m.account AND g.cap='open')
 FROM app_member m JOIN traveler u ON u.id=m.account AND u.enabled ON CONFLICT (dream,account) DO NOTHING;
CREATE TABLE IF NOT EXISTS member_invite(
 dream uuid NOT NULL, account uuid NOT NULL, hash text NOT NULL UNIQUE,
 expires timestamptz NOT NULL, epoch bigint NOT NULL, edition text NOT NULL,
 PRIMARY KEY(dream,account), FOREIGN KEY(dream,account) REFERENCES member_card ON DELETE CASCADE
);
-- A return to an older digest must not resurrect an earlier public profile or invitation.
CREATE OR REPLACE FUNCTION expire_member_consent() RETURNS trigger LANGUAGE plpgsql AS $member_card$
BEGIN
 UPDATE member_card SET nickname=NULL,avatar=NULL,edition=NULL,revision=revision+1
   WHERE dream=NEW.id AND edition IS NOT NULL;
 DELETE FROM member_invite WHERE dream=NEW.id;
 RETURN NEW;
END $member_card$;
CREATE OR REPLACE TRIGGER member_edition_changed AFTER UPDATE OF current_digest ON dream
 FOR EACH ROW WHEN (OLD.current_digest IS DISTINCT FROM NEW.current_digest)
 EXECUTE FUNCTION expire_member_consent();
COMMIT;
