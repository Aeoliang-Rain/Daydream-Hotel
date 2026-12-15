CREATE TABLE app_data_heads (
 instance_id uuid NOT NULL, app_id uuid PRIMARY KEY, contract jsonb, package_digest text,
 generation uuid, epoch integer NOT NULL DEFAULT 0, revision bigint NOT NULL DEFAULT 0,
 content text, review uuid, updated_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(instance_id,app_id) REFERENCES app_identities(instance_id,local_app_uuid)
);
--> statement-breakpoint
CREATE TABLE app_data_jobs (
 id uuid PRIMARY KEY, instance_id uuid NOT NULL, app_id uuid NOT NULL, actor uuid NOT NULL REFERENCES users,
 request_id uuid NOT NULL, request_hash text NOT NULL, base_revision bigint NOT NULL,
 target_digest text NOT NULL, contract jsonb NOT NULL, plan_digest text NOT NULL, report jsonb NOT NULL,
 candidate text, state text NOT NULL CHECK(state IN ('planned','review','approved','applied','cancelled','expired')),
 created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL DEFAULT now()+interval '1 hour',
 UNIQUE(instance_id,app_id,actor,request_id),
 FOREIGN KEY(instance_id,app_id) REFERENCES app_identities(instance_id,local_app_uuid)
);
--> statement-breakpoint
CREATE INDEX app_data_history ON app_data_jobs(app_id,created_at DESC);
--> statement-breakpoint
CREATE TABLE app_data_audit (
 seq bigserial PRIMARY KEY,job_id uuid NOT NULL REFERENCES app_data_jobs(id),actor uuid NOT NULL REFERENCES users,
 action text NOT NULL,reason text NOT NULL,at timestamptz NOT NULL DEFAULT clock_timestamp()
);
--> statement-breakpoint
CREATE TABLE app_data_person_links (
 instance_id uuid NOT NULL,app_id uuid NOT NULL,namespace text NOT NULL,source_owner text NOT NULL,
 user_id uuid NOT NULL REFERENCES users,proof_ref text NOT NULL,expires_at timestamptz NOT NULL,
 PRIMARY KEY(instance_id,app_id,namespace,source_owner),
 FOREIGN KEY(instance_id,app_id) REFERENCES app_identities(instance_id,local_app_uuid)
);
