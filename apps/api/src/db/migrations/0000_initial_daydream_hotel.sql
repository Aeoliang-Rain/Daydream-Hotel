CREATE TABLE IF NOT EXISTS "users" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "username" varchar(32) NOT NULL,
  "display_name" varchar(48) NOT NULL,
  "email" varchar(120) NOT NULL,
  "email_verified" boolean DEFAULT true NOT NULL,
  "avatar_file_id" uuid,
  "role" varchar(16) DEFAULT 'member' NOT NULL,
  "is_active" boolean DEFAULT true NOT NULL,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  "updated_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "users_username_unique" UNIQUE("username"),
  CONSTRAINT "users_email_unique" UNIQUE("email")
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "accounts" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "user_id" uuid NOT NULL REFERENCES "users"("id") ON DELETE cascade,
  "account_id" varchar(128) NOT NULL,
  "provider_id" varchar(64) DEFAULT 'credential' NOT NULL,
  "password_hash" text,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  "updated_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "uq_accounts_provider_user" UNIQUE("provider_id", "user_id")
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "sessions" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "user_id" uuid NOT NULL REFERENCES "users"("id") ON DELETE cascade,
  "token_hash" varchar(128) NOT NULL,
  "ip_address" varchar(64),
  "user_agent" text,
  "expires_at" timestamp with time zone NOT NULL,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  "updated_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "sessions_token_hash_unique" UNIQUE("token_hash")
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_sessions_user" ON "sessions" USING btree ("user_id");
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "verifications" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "identifier" varchar(128) NOT NULL,
  "purpose" varchar(32) NOT NULL,
  "user_id" uuid REFERENCES "users"("id") ON DELETE cascade,
  "challenge" text NOT NULL,
  "expires_at" timestamp with time zone NOT NULL,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "verifications_challenge_unique" UNIQUE("challenge")
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_verifications_expires" ON "verifications" USING btree ("expires_at");
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "passkeys" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "user_id" uuid NOT NULL REFERENCES "users"("id") ON DELETE cascade,
  "name" varchar(120) DEFAULT '生物识别通行密钥' NOT NULL,
  "credential_id" text NOT NULL,
  "public_key" text NOT NULL,
  "counter" integer DEFAULT 0 NOT NULL,
  "device_type" varchar(32) DEFAULT 'multiDevice' NOT NULL,
  "backed_up" boolean DEFAULT false NOT NULL,
  "transports" jsonb,
  "aaguid" varchar(64),
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "passkeys_credential_id_unique" UNIQUE("credential_id")
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_passkeys_user" ON "passkeys" USING btree ("user_id");
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "invite_codes" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "code" varchar(32) NOT NULL,
  "note" varchar(120),
  "created_by" uuid NOT NULL REFERENCES "users"("id"),
  "max_uses" integer DEFAULT 1 NOT NULL,
  "used_count" integer DEFAULT 0 NOT NULL,
  "expires_at" timestamp with time zone NOT NULL,
  "revoked_at" timestamp with time zone,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "invite_codes_code_unique" UNIQUE("code")
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "miniapp_favorites" (
  "user_id" uuid NOT NULL REFERENCES "users"("id") ON DELETE cascade,
  "app_slug" varchar(64) NOT NULL,
  "sort_order" integer DEFAULT 0 NOT NULL,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "miniapp_favorites_user_id_app_slug_pk" PRIMARY KEY("user_id", "app_slug")
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "miniapp_kv" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "app_slug" varchar(64) NOT NULL,
  "scope" varchar(16) NOT NULL,
  "owner_user_id" uuid REFERENCES "users"("id") ON DELETE cascade,
  "key" varchar(128) NOT NULL,
  "value" jsonb NOT NULL,
  "version" integer DEFAULT 1 NOT NULL,
  "updated_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "uq_miniapp_kv_slot" UNIQUE NULLS NOT DISTINCT("app_slug", "scope", "owner_user_id", "key"),
  CONSTRAINT "chk_miniapp_kv_scope_owner" CHECK (("scope" = 'app' AND "owner_user_id" IS NULL) OR ("scope" = 'user' AND "owner_user_id" IS NOT NULL))
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "miniapp_records" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "app_slug" varchar(64) NOT NULL,
  "collection" varchar(64) NOT NULL,
  "data" jsonb NOT NULL,
  "access_policy" varchar(16) DEFAULT 'members' NOT NULL,
  "created_by" uuid NOT NULL REFERENCES "users"("id"),
  "updated_by" uuid NOT NULL REFERENCES "users"("id"),
  "version" integer DEFAULT 1 NOT NULL,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  "updated_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "chk_records_access_policy" CHECK ("access_policy" IN ('members', 'owner_only'))
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_records_app_col_created" ON "miniapp_records" USING btree ("app_slug", "collection", "created_at", "id");
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_records_data_gin" ON "miniapp_records" USING gin ("data");
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "files" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "uploader_id" uuid NOT NULL REFERENCES "users"("id"),
  "app_slug" varchar(64) DEFAULT 'shell' NOT NULL,
  "original_name" varchar(255) NOT NULL,
  "mime_type" varchar(100) NOT NULL,
  "size_bytes" integer NOT NULL,
  "width" integer,
  "height" integer,
  "storage_path" varchar(512) NOT NULL,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'fk_users_avatar_file'
  ) THEN
    ALTER TABLE "users"
      ADD CONSTRAINT "fk_users_avatar_file"
      FOREIGN KEY ("avatar_file_id") REFERENCES "files"("id") ON DELETE SET NULL;
  END IF;
END $$;
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "miniapp_comments" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "app_slug" varchar(64) NOT NULL,
  "target_key" varchar(128) DEFAULT 'root' NOT NULL,
  "author_id" uuid NOT NULL REFERENCES "users"("id"),
  "content" text NOT NULL,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  "deleted_at" timestamp with time zone
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_comments_app_target" ON "miniapp_comments" USING btree ("app_slug", "target_key", "created_at");
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "miniapp_reactions" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "app_slug" varchar(64) NOT NULL,
  "target_key" varchar(128) DEFAULT 'root' NOT NULL,
  "user_id" uuid NOT NULL REFERENCES "users"("id") ON DELETE cascade,
  "reaction_type" varchar(24) NOT NULL,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "chk_reaction_type" CHECK ("reaction_type" IN ('flame', 'sparkles', 'thumb_up', 'heart'))
);
--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "uq_reaction_user" ON "miniapp_reactions" USING btree ("app_slug", "target_key", "user_id", "reaction_type");
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "activity_events" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "actor_id" uuid NOT NULL REFERENCES "users"("id"),
  "app_slug" varchar(64) NOT NULL,
  "event_type" varchar(32) NOT NULL,
  "summary" varchar(280) NOT NULL,
  "payload" jsonb,
  "comment_id" uuid REFERENCES "miniapp_comments"("id") ON DELETE cascade,
  "deleted_at" timestamp with time zone,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_activity_created" ON "activity_events" USING btree ("created_at", "id");
