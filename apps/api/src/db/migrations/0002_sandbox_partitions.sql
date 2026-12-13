CREATE TABLE miniapp_sandbox_partitions (
 partition_key varchar(64) PRIMARY KEY CONSTRAINT sandbox_key CHECK (partition_key ~ '^sbx-[0-9a-f]{32}$'),
 owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 target_slug varchar(64) NOT NULL,
 generation integer NOT NULL DEFAULT 1,
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now(),
 CONSTRAINT uq_sandbox_target UNIQUE(owner_user_id,target_slug)
);
--> statement-breakpoint
CREATE TABLE sandbox_clear_operations (
 op_id varchar(64) PRIMARY KEY,
 partition_key varchar(64) NOT NULL REFERENCES miniapp_sandbox_partitions ON DELETE CASCADE,
 owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 cleared_generation integer NOT NULL,
 new_generation integer NOT NULL,
 deleted_file_ids jsonb NOT NULL,
 completed_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT now(),
 CONSTRAINT uq_sandbox_generation UNIQUE(partition_key,cleared_generation)
);
--> statement-breakpoint
CREATE TABLE sandbox_pending_file_deletes (
 file_id uuid PRIMARY KEY,
 op_id varchar(64) NOT NULL REFERENCES sandbox_clear_operations ON DELETE CASCADE,
 partition_key varchar(64) NOT NULL REFERENCES miniapp_sandbox_partitions ON DELETE CASCADE,
 owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 storage_path varchar(512) NOT NULL,
 mime_type varchar(100) NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
--> statement-breakpoint
CREATE INDEX idx_pending_op ON sandbox_pending_file_deletes(op_id);
