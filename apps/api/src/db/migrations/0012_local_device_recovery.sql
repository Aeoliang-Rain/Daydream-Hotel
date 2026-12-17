CREATE TABLE chat_local_recoveries (
 request_id uuid PRIMARY KEY REFERENCES chat_device_requests(id),
 instance_id text NOT NULL, user_id uuid NOT NULL, device_id uuid NOT NULL,
 identity jsonb NOT NULL, reason text NOT NULL, operator_name text NOT NULL,
 approved_at timestamptz NOT NULL DEFAULT clock_timestamp(), consumed_at timestamptz
);
