ALTER TABLE users ADD COLUMN image text;
--> statement-breakpoint
ALTER TABLE accounts ADD COLUMN access_token text, ADD COLUMN refresh_token text,
  ADD COLUMN id_token text, ADD COLUMN scope text,
  ADD COLUMN access_token_expires_at timestamptz, ADD COLUMN refresh_token_expires_at timestamptz;
--> statement-breakpoint
UPDATE accounts SET account_id = user_id::text WHERE provider_id = 'credential';
--> statement-breakpoint
-- The former session hashes cannot be converted into Better Auth session tokens.
DELETE FROM sessions;
--> statement-breakpoint
ALTER TABLE sessions RENAME COLUMN token_hash TO token;
--> statement-breakpoint
DELETE FROM verifications;
--> statement-breakpoint
ALTER TABLE verifications DROP COLUMN purpose, DROP COLUMN user_id, DROP COLUMN challenge,
  ADD COLUMN value text NOT NULL, ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();
--> statement-breakpoint
CREATE INDEX idx_verifications_identifier ON verifications(identifier);
--> statement-breakpoint
ALTER TABLE passkeys ADD COLUMN transport_list text;
--> statement-breakpoint
UPDATE passkeys SET transport_list = (SELECT string_agg(t, ',' ORDER BY ord)
  FROM jsonb_array_elements_text(transports) WITH ORDINALITY AS items(t, ord)),
  public_key = rpad(translate(public_key, '-_', '+/'), ((length(public_key) + 3) / 4) * 4, '=');
--> statement-breakpoint
ALTER TABLE passkeys DROP COLUMN transports;
--> statement-breakpoint
ALTER TABLE passkeys RENAME COLUMN transport_list TO transports;
