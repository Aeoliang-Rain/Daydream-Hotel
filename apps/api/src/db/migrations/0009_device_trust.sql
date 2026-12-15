CREATE TABLE chat_device_challenges (
  nonce uuid PRIMARY KEY DEFAULT gen_random_uuid(), instance_id text NOT NULL, user_id uuid NOT NULL,
  session_tag text NOT NULL, expires_at timestamptz NOT NULL DEFAULT now()+interval '2 minutes'
);
--> statement-breakpoint
CREATE INDEX chat_challenge_expiry ON chat_device_challenges(expires_at);
--> statement-breakpoint
CREATE TABLE chat_trusted_sessions (
  session_tag text PRIMARY KEY, instance_id text NOT NULL, user_id uuid NOT NULL, device_id uuid NOT NULL,
  FOREIGN KEY (instance_id, device_id) REFERENCES chat_device_keys
);
--> statement-breakpoint
CREATE TABLE chat_device_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), instance_id text NOT NULL, user_id uuid NOT NULL,
  device_id uuid NOT NULL, identity jsonb NOT NULL, session_tag text NOT NULL,
  status text NOT NULL CHECK(status IN ('pending','recovery','approved','denied','cancelled','registered','revoked')),
  created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL DEFAULT now()+interval '15 minutes',
  changed_at timestamptz NOT NULL DEFAULT now(), decided_by uuid, signer uuid, proof jsonb
);
--> statement-breakpoint
CREATE INDEX chat_device_requests_owner ON chat_device_requests(instance_id,user_id,changed_at);
--> statement-breakpoint
CREATE UNIQUE INDEX chat_device_requests_active ON chat_device_requests(instance_id,device_id) WHERE status IN ('pending','recovery','approved');
