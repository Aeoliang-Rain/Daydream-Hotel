CREATE TABLE instances (
 instance_id uuid PRIMARY KEY, oidc_issuer text NOT NULL, platform_origin text NOT NULL,
 git_origin text NOT NULL, auth_origin text NOT NULL, timezone text NOT NULL,
 initialized_at timestamptz, UNIQUE(instance_id, oidc_issuer)
);
--> statement-breakpoint
CREATE TABLE app_identities (
 local_app_uuid uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 instance_id uuid NOT NULL REFERENCES instances, app_slug text NOT NULL,
 trusted_source_id text NOT NULL, immutable_upstream_app_id text NOT NULL,
 immutable_repo_id text, data_schema jsonb NOT NULL DEFAULT '{}',
 UNIQUE(instance_id, trusted_source_id, immutable_upstream_app_id),
 UNIQUE(instance_id, app_slug), UNIQUE(instance_id,local_app_uuid)
);
--> statement-breakpoint
-- Drizzle wraps this check and the destructive DDL in one transaction.
LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE;
--> statement-breakpoint
DO $bindings$
DECLARE
 raw text := coalesce(nullif(current_setting('daydream.subject_bindings', true), ''), '{}');
 mapping jsonb;
BEGIN
 IF NOT (raw IS JSON OBJECT WITH UNIQUE KEYS) THEN
   RAISE EXCEPTION 'Invalid subject bindings';
 END IF;
 mapping := raw::jsonb;
 IF EXISTS (SELECT FROM users WHERE NOT mapping ? id::text)
    OR EXISTS (SELECT FROM jsonb_each(mapping) m
               WHERE NOT EXISTS (SELECT FROM users WHERE id::text = m.key)
                  OR jsonb_typeof(m.value) <> 'string'
                  OR (mapping ->> m.key) !~ '^[a-zA-Z0-9_-]{1,255}$')
    OR EXISTS (SELECT FROM jsonb_each_text(mapping) GROUP BY value HAVING count(*) > 1)
    OR (EXISTS (SELECT FROM users) AND NOT EXISTS (SELECT FROM users WHERE role='admin' AND is_active))
 THEN RAISE EXCEPTION 'Complete, unique subject bindings and an active administrator required';
 END IF;
END;
$bindings$;
--> statement-breakpoint
DELETE FROM sessions;
--> statement-breakpoint
DROP TABLE accounts, passkeys, verifications, invite_codes;
--> statement-breakpoint
ALTER TABLE users
 ADD COLUMN instance_id uuid,
 ADD COLUMN oidc_issuer text,
 ADD COLUMN oidc_subject text CHECK(length(oidc_subject)>0),
 ADD COLUMN status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
 ADD COLUMN authz_revocation_epoch bigint NOT NULL DEFAULT 0 CHECK(authz_revocation_epoch>=0),
 ADD COLUMN last_deactivated_at timestamptz,
 ADD UNIQUE(instance_id,oidc_issuer,oidc_subject),
 ADD FOREIGN KEY(instance_id,oidc_issuer) REFERENCES instances(instance_id,oidc_issuer) MATCH FULL,
 ADD CHECK ((oidc_subject IS NULL)=(instance_id IS NULL));
--> statement-breakpoint
UPDATE users SET status='disabled',last_deactivated_at=clock_timestamp() WHERE NOT is_active;
--> statement-breakpoint
ALTER TABLE users DROP COLUMN is_active;
--> statement-breakpoint
ALTER TABLE sessions RENAME COLUMN token TO token_digest;
--> statement-breakpoint
ALTER TABLE sessions ADD COLUMN channel text NOT NULL CHECK(channel IN ('web_cookie','native_rust')),
 ADD COLUMN session_epoch bigint NOT NULL, ADD COLUMN absolute_expires_at timestamptz NOT NULL;
--> statement-breakpoint
CREATE TABLE consumed_native_oidc_proofs (
 instance_id uuid REFERENCES instances, proof_digest text, expires_at timestamptz NOT NULL,
 PRIMARY KEY(instance_id,proof_digest)
);
--> statement-breakpoint
CREATE TABLE oidc_transactions (
 state_digest text PRIMARY KEY, binding_digest text NOT NULL, instance_id uuid NOT NULL REFERENCES instances,
 oidc_issuer text NOT NULL, nonce text NOT NULL, invite_digest text, expires_at timestamptz NOT NULL
);
--> statement-breakpoint
CREATE INDEX oidc_expiry ON oidc_transactions(expires_at);
--> statement-breakpoint
CREATE TABLE invites (
 invite_id uuid PRIMARY KEY DEFAULT gen_random_uuid(), instance_id uuid NOT NULL REFERENCES instances,
 token_digest text UNIQUE NOT NULL, created_by uuid NOT NULL REFERENCES users,
 target_hint text NOT NULL CHECK(length(trim(target_hint))>0), purpose text NOT NULL,
 expires_at timestamptz NOT NULL, consumed_at timestamptz, revoked_at timestamptz
);
--> statement-breakpoint
CREATE TABLE api_gateway_nodes (
 instance_id uuid REFERENCES instances, node_id text, registered_at timestamptz NOT NULL DEFAULT now(),
 deregistered_at timestamptz, PRIMARY KEY(instance_id,node_id)
);
--> statement-breakpoint
CREATE TABLE revocation_operations (
 op_id uuid PRIMARY KEY DEFAULT gen_random_uuid(), global_revocation_seq BIGSERIAL UNIQUE NOT NULL,
 instance_id uuid NOT NULL REFERENCES instances, user_id uuid NOT NULL REFERENCES users,
 oidc_issuer text NOT NULL, oidc_subject text NOT NULL, target_user_epoch bigint NOT NULL,
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','completed')),
 idp_receipt jsonb, forge_receipt jsonb, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(instance_id,user_id,target_user_epoch),
 UNIQUE(op_id,instance_id,user_id,target_user_epoch,global_revocation_seq)
);
--> statement-breakpoint
CREATE TABLE revocation_node_acks (
 op_id uuid, instance_id uuid NOT NULL, user_id uuid NOT NULL, target_user_epoch bigint NOT NULL,
 global_revocation_seq bigint NOT NULL, node_id text, acked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(op_id,node_id), FOREIGN KEY(instance_id,node_id) REFERENCES api_gateway_nodes,
 FOREIGN KEY(op_id,instance_id,user_id,target_user_epoch,global_revocation_seq)
 REFERENCES revocation_operations(op_id,instance_id,user_id,target_user_epoch,global_revocation_seq)
);
--> statement-breakpoint
CREATE TABLE snapshot_grants (
 grant_id uuid PRIMARY KEY DEFAULT gen_random_uuid(), instance_id uuid NOT NULL, local_app_uuid uuid NOT NULL,
 authorizer_user_id uuid NOT NULL REFERENCES users, developer_user_id uuid NOT NULL REFERENCES users,
 authorizer_epoch bigint NOT NULL, developer_epoch bigint NOT NULL, immutable_repo_id text NOT NULL,
 allowed_fields text[] NOT NULL, allowed_file_ids uuid[] NOT NULL, purpose text NOT NULL CHECK(length(trim(purpose))>0),
 issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL, revoked_at timestamptz,
 CHECK(expires_at>issued_at AND expires_at-issued_at<=interval '168 hours'),
 FOREIGN KEY(instance_id,local_app_uuid) REFERENCES app_identities(instance_id,local_app_uuid)
);
--> statement-breakpoint
CREATE TABLE snapshot_baselines (grant_id uuid PRIMARY KEY REFERENCES snapshot_grants, body jsonb NOT NULL);
--> statement-breakpoint
CREATE FUNCTION deny_snapshot_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'immutable snapshot'; END $$;
--> statement-breakpoint
CREATE TRIGGER freeze_baseline BEFORE UPDATE OR DELETE ON snapshot_baselines
 FOR EACH ROW EXECUTE FUNCTION deny_snapshot_change();
--> statement-breakpoint
CREATE TABLE snapshot_debug_spaces (
 grant_id uuid PRIMARY KEY REFERENCES snapshot_grants, body jsonb NOT NULL, generation bigint NOT NULL DEFAULT 1
);
--> statement-breakpoint
CREATE TABLE snapshot_files (
 grant_id uuid REFERENCES snapshot_grants, clone_id uuid DEFAULT gen_random_uuid(), blob_id text NOT NULL,
 PRIMARY KEY(grant_id,clone_id)
);
--> statement-breakpoint
CREATE TABLE snapshot_resets (grant_id uuid REFERENCES snapshot_grants, request_id uuid, generation bigint NOT NULL, PRIMARY KEY(grant_id,request_id));
--> statement-breakpoint
CREATE TABLE global_pool (
 instance_id uuid PRIMARY KEY REFERENCES instances, capacity bigint NOT NULL DEFAULT 21474836480,
 reserved bigint NOT NULL DEFAULT 0 CHECK(reserved>=0), settled bigint NOT NULL DEFAULT 0 CHECK(settled>=0),
 pending bigint NOT NULL DEFAULT 0 CHECK(pending>=0)
);
--> statement-breakpoint
CREATE TABLE bucket_pool (
 instance_id uuid REFERENCES instances, bucket text CHECK(bucket IN ('chat_media','user_files','app_packages')),
 capacity bigint NOT NULL, reserved bigint NOT NULL DEFAULT 0 CHECK(reserved>=0),
 settled bigint NOT NULL DEFAULT 0 CHECK(settled>=0), pending bigint NOT NULL DEFAULT 0 CHECK(pending>=0),
 thumbs_reserved bigint NOT NULL DEFAULT 0 CHECK(thumbs_reserved>=0),
 thumbs_settled bigint NOT NULL DEFAULT 0 CHECK(thumbs_settled>=0),
 thumbs_pending bigint NOT NULL DEFAULT 0 CHECK(thumbs_pending>=0), PRIMARY KEY(instance_id,bucket)
);
--> statement-breakpoint
CREATE TABLE staging_transcode_temp (
 instance_id uuid PRIMARY KEY REFERENCES instances, capacity bigint NOT NULL DEFAULT 1073741824,
 reserved bigint NOT NULL DEFAULT 0 CHECK(reserved>=0)
);
--> statement-breakpoint
CREATE TABLE user_daily_quota (
 instance_id uuid REFERENCES instances, user_id uuid REFERENCES users, accounting_day date,
 capacity bigint NOT NULL DEFAULT 1073741824, reserved bigint NOT NULL DEFAULT 0 CHECK(reserved>=0),
 settled bigint NOT NULL DEFAULT 0 CHECK(settled>=0), PRIMARY KEY(instance_id,user_id,accounting_day)
);
--> statement-breakpoint
CREATE TABLE write_leases (
 receipt_id uuid PRIMARY KEY DEFAULT gen_random_uuid(), instance_id uuid NOT NULL REFERENCES instances,
 user_id uuid NOT NULL REFERENCES users, idempotency_key text NOT NULL, auth_domain text NOT NULL, bucket text NOT NULL,
 accounting_day date NOT NULL, fencing_token bigserial, state text NOT NULL DEFAULT 'ACTIVE'
 CHECK(state IN ('ACTIVE','FENCED_DRAINING','PENDING_PHYSICAL_DELETE','RELEASED')),
 original bigint NOT NULL, thumbnail bigint NOT NULL, staging bigint NOT NULL,
 storage_path text, expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '5 minutes',
 UNIQUE(instance_id,user_id,idempotency_key)
);
--> statement-breakpoint
CREATE TABLE physical_blobs (
 blob_id text PRIMARY KEY, instance_id uuid NOT NULL REFERENCES instances, auth_domain text NOT NULL, bucket text NOT NULL,
 storage_path text NOT NULL UNIQUE, content_sha256 text NOT NULL, byte_length bigint NOT NULL,
 thumbnail boolean NOT NULL, total_ref_count integer NOT NULL DEFAULT 0 CHECK(total_ref_count>=0),
 protected_ref_count integer NOT NULL DEFAULT 0 CHECK(protected_ref_count BETWEEN 0 AND total_ref_count),
 active_readers integer NOT NULL DEFAULT 0 CHECK(active_readers>=0), tombstoned boolean NOT NULL DEFAULT false
);
--> statement-breakpoint
CREATE TABLE blob_references (
 blob_id text REFERENCES physical_blobs, ref_kind text, ref_id text, PRIMARY KEY(blob_id,ref_kind,ref_id)
);
--> statement-breakpoint
CREATE TABLE read_leases (
 lease_id uuid PRIMARY KEY DEFAULT gen_random_uuid(), blob_id text NOT NULL REFERENCES physical_blobs,
 owner_generation uuid NOT NULL
);
--> statement-breakpoint
CREATE INDEX read_lease_owner ON read_leases(owner_generation,blob_id);
--> statement-breakpoint
CREATE TABLE pending_physical_deletes (
 blob_id text PRIMARY KEY, receipt_id uuid REFERENCES write_leases, settled_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
