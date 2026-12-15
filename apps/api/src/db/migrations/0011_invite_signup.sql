DELETE FROM oidc_transactions WHERE invite_digest IS NOT NULL;
--> statement-breakpoint
ALTER TABLE oidc_transactions DROP COLUMN invite_digest;
--> statement-breakpoint
DELETE FROM invites;
--> statement-breakpoint
ALTER TABLE invites
 DROP COLUMN target_hint,
 ADD COLUMN signup_started_at timestamptz,
 ADD COLUMN signup_username text,
 ADD COLUMN signup_subject text;
--> statement-breakpoint
CREATE INDEX invites_pending_signup_name ON invites (lower(signup_username))
 WHERE consumed_at IS NULL AND revoked_at IS NULL AND signup_username IS NOT NULL;
