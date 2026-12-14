ALTER TABLE instances ADD COLUMN package_org_name text,
 ADD COLUMN immutable_package_org_id bigint,
 ADD CONSTRAINT package_org_identity CHECK (
   (package_org_name IS NULL AND immutable_package_org_id IS NULL) OR
   (package_org_name IS NOT NULL AND package_org_name = 'daydream-packages'
     AND immutable_package_org_id IS NOT NULL AND immutable_package_org_id > 0));
--> statement-breakpoint
CREATE FUNCTION protect_forge_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME='instances' THEN
   IF OLD.immutable_package_org_id IS NULL OR
      OLD.immutable_package_org_id IS NOT DISTINCT FROM NEW.immutable_package_org_id THEN
     RETURN NEW;
   END IF;
 END IF;
 RAISE EXCEPTION 'Immutable identity';
END $$;
--> statement-breakpoint
CREATE TRIGGER immutable_package_org BEFORE UPDATE ON instances FOR EACH ROW EXECUTE FUNCTION protect_forge_identity();
--> statement-breakpoint
CREATE TABLE forge_principals (
 instance_id uuid NOT NULL REFERENCES instances(instance_id),
 user_id uuid NOT NULL REFERENCES users(id), login text NOT NULL, forge_id bigint NOT NULL CHECK(forge_id>0),
 PRIMARY KEY(instance_id,user_id), UNIQUE(instance_id,forge_id)
);
--> statement-breakpoint
CREATE TABLE forge_repositories (
 instance_id uuid NOT NULL REFERENCES instances(instance_id), immutable_repo_id bigint NOT NULL CHECK(immutable_repo_id>0),
 local_app_uuid uuid UNIQUE NOT NULL REFERENCES app_identities(local_app_uuid),
 slug text UNIQUE NOT NULL CHECK(slug <> 'shell' AND slug NOT LIKE 'sbx-%'),
 PRIMARY KEY(instance_id,immutable_repo_id), UNIQUE(instance_id,local_app_uuid),
 FOREIGN KEY(instance_id,local_app_uuid) REFERENCES app_identities(instance_id,local_app_uuid)
);
--> statement-breakpoint
CREATE TRIGGER retain_app_identity BEFORE UPDATE OR DELETE ON forge_repositories FOR EACH ROW EXECUTE FUNCTION protect_forge_identity();
--> statement-breakpoint
-- Unmapped partitions are permanently reserved. They cannot be adopted by
-- registering a new app under a legacy slug.
CREATE TABLE app_partition_keys (
 slug text PRIMARY KEY, local_app_uuid uuid UNIQUE REFERENCES app_identities(local_app_uuid),
 UNIQUE(slug,local_app_uuid)
);
--> statement-breakpoint
CREATE TRIGGER retain_partition BEFORE UPDATE OR DELETE ON app_partition_keys FOR EACH ROW EXECUTE FUNCTION protect_forge_identity();
--> statement-breakpoint
CREATE FUNCTION bind_app_partition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME='forge_repositories' THEN
   IF NOT EXISTS (SELECT 1 FROM app_identities a WHERE a.instance_id=NEW.instance_id
      AND a.local_app_uuid=NEW.local_app_uuid AND a.app_slug=NEW.slug
      AND a.trusted_source_id='self' AND a.immutable_repo_id=NEW.immutable_repo_id::text
      AND a.immutable_upstream_app_id=NEW.immutable_repo_id::text) THEN
     RAISE EXCEPTION 'Identity mismatch';
   END IF;
   INSERT INTO app_partition_keys VALUES(NEW.slug,NEW.local_app_uuid);
 ELSE
   IF TG_OP='UPDATE' AND OLD.app_slug IS DISTINCT FROM NEW.app_slug THEN RAISE EXCEPTION 'Partition change'; END IF;
   INSERT INTO app_partition_keys(slug) VALUES(NEW.app_slug) ON CONFLICT DO NOTHING;
   SELECT local_app_uuid INTO NEW.local_app_uuid FROM app_partition_keys WHERE slug=NEW.app_slug;
 END IF;
 RETURN NEW;
END $$;
--> statement-breakpoint
CREATE TRIGGER bind_repository BEFORE INSERT ON forge_repositories FOR EACH ROW EXECUTE FUNCTION bind_app_partition();
--> statement-breakpoint
DO $$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['miniapp_kv','miniapp_records','miniapp_favorites','miniapp_comments','miniapp_reactions','files','activity_events'] LOOP
  EXECUTE format('INSERT INTO app_partition_keys(slug) SELECT DISTINCT app_slug FROM %I ON CONFLICT DO NOTHING',t);
  EXECUTE format('ALTER TABLE %I ADD COLUMN local_app_uuid uuid, ADD FOREIGN KEY(app_slug,local_app_uuid) REFERENCES app_partition_keys(slug,local_app_uuid)',t);
  EXECUTE format('CREATE TRIGGER bind_partition BEFORE INSERT OR UPDATE OF app_slug,local_app_uuid ON %I FOR EACH ROW EXECUTE FUNCTION bind_app_partition()',t);
 END LOOP;
END $$;
--> statement-breakpoint
CREATE TABLE short_git_credentials (
 credential_id uuid PRIMARY KEY, secret_digest bytea UNIQUE NOT NULL CHECK(octet_length(secret_digest)=32),
 instance_id uuid NOT NULL, user_id uuid NOT NULL, immutable_repo_id bigint NOT NULL,
 session_id text NOT NULL, mode text NOT NULL CHECK(mode IN ('read','write')),
 allowed_ref_prefix text, bound_user_epoch bigint NOT NULL CHECK(bound_user_epoch>=0),
 issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL, revoked_at timestamptz,
 CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '1800 seconds'),
 CHECK((mode='read' AND allowed_ref_prefix IS NULL) OR
 (mode='write' AND allowed_ref_prefix IS NOT NULL AND allowed_ref_prefix ~ '^refs/(heads|tags)/')),
 FOREIGN KEY(instance_id,user_id) REFERENCES forge_principals,
 FOREIGN KEY(instance_id,immutable_repo_id) REFERENCES forge_repositories
);
--> statement-breakpoint
CREATE INDEX live_git_user ON short_git_credentials(instance_id,user_id) WHERE revoked_at IS NULL;
--> statement-breakpoint
CREATE TABLE trusted_source_watermarks (
 instance_id uuid NOT NULL REFERENCES instances(instance_id), source_id text NOT NULL,
 highest_catalog_sequence bigint NOT NULL CHECK(highest_catalog_sequence BETWEEN 1 AND 9007199254740991),
 tier1_raw_envelope_sha256 text NOT NULL CHECK(tier1_raw_envelope_sha256 ~ '^[0-9a-f]{64}$'),
 payload_sha256 text NOT NULL, revoked_kids jsonb NOT NULL,anchor jsonb NOT NULL,
 verification_keys jsonb NOT NULL DEFAULT '[]', PRIMARY KEY(instance_id,source_id)
);
--> statement-breakpoint
CREATE TABLE catalog_instance_state (
 instance_id uuid PRIMARY KEY REFERENCES instances(instance_id),
 highest_catalog_sequence bigint NOT NULL DEFAULT 0 CHECK(highest_catalog_sequence BETWEEN 0 AND 9007199254740991),
 tier1_envelope_utf8 bytea CHECK(octet_length(tier1_envelope_utf8)<=262144),
 revoked_kids jsonb NOT NULL DEFAULT '[]'
);
--> statement-breakpoint
CREATE TABLE package_quarantine (
 id uuid PRIMARY KEY, instance_id uuid NOT NULL REFERENCES instances(instance_id),
 uploader_id uuid NOT NULL REFERENCES users(id), sha256 text NOT NULL, blob_id uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
--> statement-breakpoint
CREATE TABLE provenance_drafts (
 id uuid PRIMARY KEY, instance_id uuid NOT NULL, immutable_repo_id bigint NOT NULL,
 immutable_actor_id bigint NOT NULL, user_id uuid NOT NULL, actor_epoch bigint NOT NULL,
 event text NOT NULL CHECK(event='protected_tag'), full_ref text NOT NULL,
 resolved_commit_sha text NOT NULL, trusted_workflow_digest text NOT NULL, base_image_digest text NOT NULL,
 bound_run_id bigint NOT NULL, bound_index_in_repo bigint NOT NULL, bound_job_id bigint NOT NULL,
 bound_task_id bigint NOT NULL, bound_attempt bigint NOT NULL CHECK(bound_attempt BETWEEN 1 AND 9007199254740991),
 artifact_sha256_map jsonb NOT NULL, total_bytes integer NOT NULL CHECK(total_bytes BETWEEN 1 AND 8388608),
 item jsonb NOT NULL, manifest jsonb NOT NULL, blob_id uuid NOT NULL,
 state text NOT NULL CHECK(state IN ('STAGED_AWAITING_RUN_SUCCESS','CONSUMED_SIGNING','PUBLISHED','REJECTED_TASK_NOT_SUCCESS','REJECTED_AUTHZ_INVALIDATED','REJECTED','REVOKED')),
 frozen_tier2_envelope_utf8 bytea, package_manifest_digest text, package_manifest_size integer,
 CHECK ((frozen_tier2_envelope_utf8 IS NULL AND package_manifest_digest IS NULL AND package_manifest_size IS NULL) OR
 (frozen_tier2_envelope_utf8 IS NOT NULL AND package_manifest_digest IS NOT NULL AND package_manifest_size IS NOT NULL
 AND package_manifest_size BETWEEN 1 AND 65536 AND package_manifest_size=octet_length(frozen_tier2_envelope_utf8)
 AND package_manifest_digest=encode(sha256(frozen_tier2_envelope_utf8),'hex'))),
 UNIQUE(instance_id,bound_run_id,bound_attempt), UNIQUE(instance_id,bound_task_id),
 FOREIGN KEY(instance_id,immutable_repo_id) REFERENCES forge_repositories,
 FOREIGN KEY(instance_id,user_id) REFERENCES forge_principals
);
--> statement-breakpoint
CREATE TABLE source_imports (
 id uuid PRIMARY KEY, instance_id uuid NOT NULL REFERENCES instances,source_id text NOT NULL CHECK(source_id<>'self'),
 upstream_origin text NOT NULL, upstream_instance_id text NOT NULL,
 upstream_source_id text NOT NULL, upstream_uuid uuid NOT NULL,
 upstream_id text NOT NULL, tier1 bytea NOT NULL CHECK(octet_length(tier1)<=262144),
 tier2 bytea NOT NULL CHECK(octet_length(tier2)<=65536), user_id uuid NOT NULL REFERENCES users,
 blob_id uuid NOT NULL, approved_by uuid REFERENCES users, state text NOT NULL CHECK(state IN ('PENDING','PUBLISHED','REJECTED')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),UNIQUE(instance_id,id)
);
--> statement-breakpoint
CREATE TABLE source_mirrors (
 instance_id uuid NOT NULL REFERENCES instances,source_id text NOT NULL, tag text NOT NULL,
 commit_sha text NOT NULL, pack bytea NOT NULL CHECK(octet_length(pack)<=16777216),
 PRIMARY KEY(instance_id,source_id,tag,commit_sha)
);
--> statement-breakpoint
CREATE TABLE catalog_packages (
 instance_id uuid NOT NULL, local_app_uuid uuid NOT NULL, version text NOT NULL,
 draft_id uuid UNIQUE REFERENCES provenance_drafts(id),import_id uuid UNIQUE,
 FOREIGN KEY(instance_id,import_id) REFERENCES source_imports(instance_id,id),
 CHECK(num_nonnulls(draft_id,import_id)=1),item jsonb NOT NULL,
 tier2_envelope_utf8 bytea NOT NULL CHECK(octet_length(tier2_envelope_utf8)<=65536),
 catalog_sequence bigint NOT NULL, active boolean NOT NULL DEFAULT true,
 PRIMARY KEY(instance_id,local_app_uuid,version),
 FOREIGN KEY(instance_id,local_app_uuid) REFERENCES app_identities(instance_id,local_app_uuid)
);
--> statement-breakpoint
CREATE UNIQUE INDEX single_active_package ON catalog_packages(instance_id,local_app_uuid) WHERE active;
--> statement-breakpoint
CREATE TABLE forge_revocations (
 op_id text PRIMARY KEY,instance_id uuid NOT NULL,user_id uuid NOT NULL,target_user_epoch bigint NOT NULL,
 receipt jsonb NOT NULL,FOREIGN KEY(instance_id,user_id) REFERENCES forge_principals
);
