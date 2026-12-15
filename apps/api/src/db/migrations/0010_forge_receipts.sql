CREATE TABLE forge_creation_receipts (
 instance_id uuid NOT NULL REFERENCES instances,
 slug text NOT NULL,
 user_id uuid NOT NULL REFERENCES users,
 actor_id bigint NOT NULL,
 request_hash text NOT NULL,
 repo_id bigint NOT NULL CHECK (repo_id>0),
 initialized boolean NOT NULL DEFAULT false,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(instance_id,slug)
);
