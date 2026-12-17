ALTER TABLE "miniapp_kv" DROP CONSTRAINT IF EXISTS "chk_miniapp_kv_scope_owner";
--> statement-breakpoint
ALTER TABLE "miniapp_kv" ADD CONSTRAINT "chk_miniapp_kv_scope_owner" CHECK ((("scope" IN ('app', 'shared')) AND "owner_user_id" IS NULL) OR ("scope" = 'user' AND "owner_user_id" IS NOT NULL));
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_miniapp_kv_prefix" ON "miniapp_kv" USING btree ("app_slug", "scope", "owner_user_id", "key" text_pattern_ops);
--> statement-breakpoint
ALTER TABLE "miniapp_records" DROP CONSTRAINT IF EXISTS "chk_records_access_policy";
--> statement-breakpoint
ALTER TABLE "miniapp_records" DROP CONSTRAINT IF EXISTS "chk_miniapp_records_access_policy";
--> statement-breakpoint
UPDATE "miniapp_records" SET "access_policy" = 'private' WHERE "access_policy" = 'owner_only';
--> statement-breakpoint
UPDATE "miniapp_records" SET "access_policy" = 'members_write' WHERE "access_policy" = 'members';
--> statement-breakpoint
ALTER TABLE "miniapp_records" ALTER COLUMN "access_policy" SET DEFAULT 'members_read';
--> statement-breakpoint
ALTER TABLE "miniapp_records" ADD CONSTRAINT "chk_miniapp_records_access_policy" CHECK ("access_policy" IN ('private', 'members_read', 'members_write'));
--> statement-breakpoint
ALTER TABLE "miniapp_records" ADD COLUMN IF NOT EXISTS "idempotency_key" varchar(128);
--> statement-breakpoint
ALTER TABLE "miniapp_records" ADD COLUMN IF NOT EXISTS "idempotency_hash" char(64);
--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "uq_miniapp_records_idempotency" ON "miniapp_records" USING btree ("app_slug", "collection", "created_by", "idempotency_key") WHERE "idempotency_key" IS NOT NULL;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_records_app_col_updated" ON "miniapp_records" USING btree ("app_slug", "collection", "updated_at", "id");
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "miniapp_consents" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "user_id" uuid NOT NULL REFERENCES "users"("id") ON DELETE cascade,
  "app_slug" varchar(64) NOT NULL,
  "scope_kind" varchar(16) NOT NULL,
  "policy_hash" char(64) NOT NULL,
  "policy_snapshot" jsonb NOT NULL,
  "decision" varchar(16) NOT NULL,
  "updated_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "uq_miniapp_consents_user_app_scope" UNIQUE("user_id", "app_slug", "scope_kind"),
  CONSTRAINT "chk_miniapp_consents_scope_kind" CHECK ("scope_kind" IN ('net', 'commands')),
  CONSTRAINT "chk_miniapp_consents_decision" CHECK ("decision" IN ('granted', 'revoked'))
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "miniapp_egress_audit" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "user_id" uuid NOT NULL REFERENCES "users"("id") ON DELETE cascade,
  "app_slug" varchar(64) NOT NULL,
  "endpoint_id" varchar(64) NOT NULL,
  "origin" text NOT NULL,
  "method" varchar(16) NOT NULL,
  "status_code" integer,
  "req_bytes" integer DEFAULT 0 NOT NULL,
  "res_bytes" integer DEFAULT 0 NOT NULL,
  "duration_ms" integer DEFAULT 0 NOT NULL,
  "outcome" varchar(32) NOT NULL,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "idx_miniapp_egress_audit_user_app" ON "miniapp_egress_audit" USING btree ("user_id", "app_slug", "created_at" DESC);
