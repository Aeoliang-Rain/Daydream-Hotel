-- Run in the migrator's transaction. No concurrent activity may cross the archive boundary.
LOCK TABLE miniapp_comments, miniapp_reactions, activity_events IN ACCESS EXCLUSIVE MODE;
--> statement-breakpoint
CREATE TABLE archived_miniapp_comments AS TABLE miniapp_comments;
--> statement-breakpoint
CREATE TABLE archived_miniapp_reactions AS TABLE miniapp_reactions;
--> statement-breakpoint
CREATE TABLE archived_comment_events AS SELECT * FROM activity_events WHERE event_type='comment_posted';
--> statement-breakpoint
DO $$
DECLARE
  retained bigint := (SELECT count(*) FROM activity_events WHERE event_type <> 'comment_posted');
BEGIN
  IF (SELECT count(*) FROM archived_miniapp_comments) <> (SELECT count(*) FROM miniapp_comments)
    OR (SELECT count(*) FROM archived_miniapp_reactions) <> (SELECT count(*) FROM miniapp_reactions)
    OR (SELECT count(*) FROM archived_comment_events) <> (SELECT count(*) FROM activity_events WHERE event_type='comment_posted')
    OR EXISTS (TABLE miniapp_comments EXCEPT ALL TABLE archived_miniapp_comments)
    OR EXISTS (TABLE miniapp_reactions EXCEPT ALL TABLE archived_miniapp_reactions)
    OR EXISTS (SELECT * FROM activity_events WHERE event_type='comment_posted' EXCEPT ALL TABLE archived_comment_events)
  THEN RAISE EXCEPTION 'Incomplete archive'; END IF;
  ALTER TABLE activity_events DROP CONSTRAINT activity_events_comment_id_fkey;
  DELETE FROM activity_events WHERE event_type='comment_posted';
  IF retained <> (SELECT count(*) FROM activity_events) THEN RAISE EXCEPTION 'Activity mismatch'; END IF;
END $$;
--> statement-breakpoint
CREATE FUNCTION reject_archive_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'Read-only archive'; END $$;
--> statement-breakpoint
CREATE TRIGGER readonly BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON archived_miniapp_comments FOR EACH STATEMENT EXECUTE FUNCTION reject_archive_change();
--> statement-breakpoint
CREATE TRIGGER readonly BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON archived_miniapp_reactions FOR EACH STATEMENT EXECUTE FUNCTION reject_archive_change();
--> statement-breakpoint
CREATE TRIGGER readonly BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON archived_comment_events FOR EACH STATEMENT EXECUTE FUNCTION reject_archive_change();
--> statement-breakpoint
DROP TABLE miniapp_comments, miniapp_reactions;
--> statement-breakpoint
CREATE TABLE chat_instance_state (
  instance_id text PRIMARY KEY,
  last_event_seq bigint NOT NULL DEFAULT 0,
  active_channel_epoch_id bigint NOT NULL DEFAULT 1,
  active_roster_version bigint NOT NULL DEFAULT 1,
  latest_kt_seq bigint NOT NULL DEFAULT 0,
  latest_kt_entry_sha256 text NOT NULL DEFAULT repeat('0',64)
);
--> statement-breakpoint
CREATE TABLE chat_channel_epochs (
  instance_id text REFERENCES chat_instance_state,
  channel_epoch_id bigint,
  roster_version bigint NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  message_count integer NOT NULL DEFAULT 0 CHECK (message_count BETWEEN 0 AND 1000),
  PRIMARY KEY(instance_id,channel_epoch_id)
);
--> statement-breakpoint
CREATE TABLE chat_device_keys (
  instance_id text REFERENCES chat_instance_state, device_id uuid, user_id uuid NOT NULL REFERENCES users,
  identity_sign_pub_key_base64 text NOT NULL UNIQUE, identity_dh_pub_key_base64 text NOT NULL UNIQUE,
  registered_at timestamptz NOT NULL DEFAULT clock_timestamp(), revoked_at timestamptz,
  PRIMARY KEY(instance_id,device_id)
);
--> statement-breakpoint
CREATE TABLE chat_device_prekeys (
  instance_id text, device_id uuid, pre_key_id integer CHECK (pre_key_id>=0),
  pre_key_kind text NOT NULL CHECK(pre_key_kind='one_time'),
  public_key text NOT NULL UNIQUE, signed_record jsonb NOT NULL,
  expires_at timestamptz NOT NULL, claimed_at timestamptz, invalidated_at timestamptz,
  claimed_by uuid, claimed_epoch bigint,
  PRIMARY KEY(instance_id,device_id,pre_key_id),
  FOREIGN KEY(instance_id,device_id) REFERENCES chat_device_keys
);
--> statement-breakpoint
CREATE TABLE chat_key_transparency_log (
  instance_id text REFERENCES chat_instance_state, kt_seq bigint, entry jsonb NOT NULL,
  PRIMARY KEY(instance_id,kt_seq)
);
--> statement-breakpoint
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON chat_key_transparency_log FOR EACH STATEMENT EXECUTE FUNCTION reject_archive_change();
--> statement-breakpoint
CREATE TABLE chat_revocations (
  instance_id text REFERENCES chat_instance_state, user_id uuid, operation text,
  epoch bigint NOT NULL, roster bigint NOT NULL, PRIMARY KEY(instance_id,user_id,operation)
);
--> statement-breakpoint
CREATE TABLE chat_epoch_sender_keys (
  instance_id text, channel_epoch_id bigint, sender_device_id uuid, recipient_device_id uuid,
  recipient_pre_key_id integer NOT NULL, envelope jsonb NOT NULL,
  PRIMARY KEY(instance_id,channel_epoch_id,sender_device_id,recipient_device_id),
  UNIQUE(instance_id,recipient_device_id,recipient_pre_key_id),
  FOREIGN KEY(instance_id,recipient_device_id,recipient_pre_key_id) REFERENCES chat_device_prekeys,
  FOREIGN KEY(instance_id,sender_device_id) REFERENCES chat_device_keys,
  FOREIGN KEY(instance_id,channel_epoch_id) REFERENCES chat_channel_epochs
);
--> statement-breakpoint
CREATE TABLE chat_encrypted_key_backups (
  instance_id text REFERENCES chat_instance_state, user_id uuid REFERENCES users, archive_id uuid,
  publication_order bigint GENERATED ALWAYS AS IDENTITY,
  part integer NOT NULL CHECK (part BETWEEN 0 AND 25),
  encrypted_archive text NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY(instance_id,user_id,archive_id,part)
);
--> statement-breakpoint
CREATE TABLE chat_messages (
  instance_id text, message_id uuid PRIMARY KEY, event_seq bigint NOT NULL,
  sender_user_id uuid NOT NULL REFERENCES users, sender_device_id uuid NOT NULL,
  channel_epoch_id bigint NOT NULL, chain_step integer NOT NULL CHECK(chain_step>=0),
  client_msg_id text NOT NULL, request_digest text NOT NULL,
  envelope_kind text NOT NULL CHECK(envelope_kind IN ('text','share_card','reaction')),
  card_local_app_uuid uuid, iv_base64 text, padded_ciphertext_base64 text, ciphertext_sha256 text, signature_base64 text,
  pinned boolean NOT NULL DEFAULT false, stars uuid[] NOT NULL DEFAULT '{}',
  lifecycle_state text NOT NULL DEFAULT 'active' CHECK(lifecycle_state IN ('active','recalled','admin_deleted')),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE(instance_id,sender_user_id,client_msg_id),
  UNIQUE(instance_id,channel_epoch_id,sender_device_id,chain_step),
  UNIQUE(instance_id,event_seq),
  FOREIGN KEY(instance_id,sender_device_id) REFERENCES chat_device_keys,
  FOREIGN KEY(instance_id,channel_epoch_id) REFERENCES chat_channel_epochs,
  CHECK (num_nonnulls(iv_base64,padded_ciphertext_base64,ciphertext_sha256,signature_base64)
    = CASE WHEN lifecycle_state='active' THEN 4 ELSE 0 END)
);
--> statement-breakpoint
CREATE INDEX chat_rate ON chat_messages(instance_id,sender_user_id,created_at);
--> statement-breakpoint
CREATE TABLE chat_media_uploads (
  instance_id text REFERENCES chat_instance_state, media_id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users,
  upload_key text NOT NULL, status text NOT NULL CHECK(status IN ('WRITING','STAGED_UNLINKED','LINKED','DELETED')),
  message_id uuid REFERENCES chat_messages, position integer, expires_at timestamptz NOT NULL,
  orig_blob uuid, thumb_blob uuid, orig_size integer NOT NULL, thumb_size integer NOT NULL,
  orig_hash text, thumb_hash text, receipt_id text NOT NULL, fencing_token text NOT NULL,
  UNIQUE(instance_id,user_id,upload_key), UNIQUE(message_id,position)
);
--> statement-breakpoint
CREATE INDEX chat_media_expiry ON chat_media_uploads(instance_id,status,expires_at);
--> statement-breakpoint
-- Only references go into events. Erasure must also cover replay and reconnect.
CREATE TABLE chat_events (
  instance_id text, event_seq bigint, channel_epoch_id bigint NOT NULL, event_kind text NOT NULL,
  message_id uuid REFERENCES chat_messages, media_id uuid, kt_seq bigint,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY(instance_id,event_seq), FOREIGN KEY(instance_id,channel_epoch_id) REFERENCES chat_channel_epochs
);
