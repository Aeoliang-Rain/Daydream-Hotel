CREATE INDEX IF NOT EXISTS idx_chat_sender_keys_recipient
  ON chat_epoch_sender_keys(instance_id, channel_epoch_id, recipient_device_id);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_chat_prekeys_unclaimed
  ON chat_device_prekeys(instance_id, device_id, pre_key_id)
  WHERE claimed_at IS NULL AND invalidated_at IS NULL;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_chat_prekeys_claimed_epoch
  ON chat_device_prekeys(instance_id, device_id, claimed_by, claimed_epoch, pre_key_id)
  WHERE claimed_at IS NOT NULL AND invalidated_at IS NULL;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_chat_device_keys_user
  ON chat_device_keys(instance_id, user_id)
  WHERE revoked_at IS NULL;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_files_app_uploader
  ON files(app_slug, uploader_id);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_users_avatar_file
  ON users(avatar_file_id)
  WHERE avatar_file_id IS NOT NULL;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_write_leases_active_expiry
  ON write_leases(instance_id, expires_at)
  WHERE state IN ('ACTIVE', 'FENCED_DRAINING');
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_pending_physical_deletes_unsettled
  ON pending_physical_deletes(created_at, blob_id)
  WHERE settled_at IS NULL;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_snapshot_grants_active_expiry
  ON snapshot_grants(instance_id, expires_at)
  WHERE revoked_at IS NULL;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_revocation_ops_instance_seq
  ON revocation_operations(instance_id, global_revocation_seq);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_revocation_acks_node_seq
  ON revocation_node_acks(instance_id, node_id, global_revocation_seq);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_sessions_expiry
  ON sessions(expires_at, absolute_expires_at);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_consumed_native_proofs_expiry
  ON consumed_native_oidc_proofs(expires_at);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS idx_chat_backups_user_pub
  ON chat_encrypted_key_backups(instance_id, user_id, publication_order DESC)
  WHERE part = 0;
--> statement-breakpoint
DROP INDEX IF EXISTS idx_records_data_gin;
