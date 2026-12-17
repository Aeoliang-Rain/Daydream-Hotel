CREATE TABLE forge_window_tickets (
  ticket_hash text PRIMARY KEY CHECK (ticket_hash ~ '^[0-9a-f]{64}$'),
  instance_id uuid NOT NULL REFERENCES instances(instance_id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  session_id uuid NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  authz_epoch bigint NOT NULL,
  login text NOT NULL CHECK (login <> '' AND login !~ '[[:cntrl:]]'),
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
--> statement-breakpoint
CREATE INDEX forge_window_ticket_expiry ON forge_window_tickets(expires_at);
--> statement-breakpoint
CREATE UNIQUE INDEX forge_window_ticket_session ON forge_window_tickets(session_id);
