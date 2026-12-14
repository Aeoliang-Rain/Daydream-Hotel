import { sql } from "drizzle-orm";
import {
  bigint,
  boolean,
  char,
  check,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  timestamp,
  unique,
  uniqueIndex,
  uuid,
  varchar,
} from "drizzle-orm/pg-core";

export const instances = pgTable("instances", {
  instanceId: uuid("instance_id").primaryKey(),
  oidcIssuer: text("oidc_issuer").notNull(),
  platformOrigin: text("platform_origin").notNull(),
  gitOrigin: text("git_origin").notNull(),
  authOrigin: text("auth_origin").notNull(),
  timezone: text("timezone").notNull(),
  initializedAt: timestamp("initialized_at", { withTimezone: true }),
});
export const appIdentities = pgTable("app_identities", {
  localAppUuid: uuid("local_app_uuid").defaultRandom().primaryKey(),
  instanceId: uuid("instance_id")
    .notNull()
    .references(() => instances.instanceId),
  appSlug: text("app_slug").notNull(),
  trustedSourceId: text("trusted_source_id").notNull(),
  immutableUpstreamAppId: text("immutable_upstream_app_id").notNull(),
  immutableRepoId: text("immutable_repo_id"),
  dataSchema: jsonb("data_schema").notNull().default({}),
});
export const users = pgTable("users", {
  id: uuid("id").defaultRandom().primaryKey(),
  username: varchar("username", { length: 32 }).notNull().unique(),
  displayName: varchar("display_name", { length: 48 }).notNull(),
  email: varchar("email", { length: 120 }).notNull().unique(),
  image: text("image"),
  emailVerified: boolean("email_verified").notNull().default(true),
  avatarFileId: uuid("avatar_file_id"),
  role: varchar("role", { length: 16 }).$type<"admin" | "member">().notNull().default("member"),
  instanceId: uuid("instance_id"),
  oidcIssuer: text("oidc_issuer"),
  oidcSubject: text("oidc_subject"),
  status: text("status").$type<"active" | "disabled">().notNull().default("active"),
  authzRevocationEpoch: bigint("authz_revocation_epoch", { mode: "bigint" }).notNull().default(0n),
  lastDeactivatedAt: timestamp("last_deactivated_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
});

export const sessions = pgTable(
  "sessions",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    channel: text("channel").$type<"web_cookie" | "native_rust">().notNull(),
    sessionEpoch: bigint("session_epoch", { mode: "bigint" }).notNull(),
    absoluteExpiresAt: timestamp("absolute_expires_at", { withTimezone: true }).notNull(),
    tokenDigest: varchar("token_digest", { length: 128 }).notNull().unique(),
    ipAddress: varchar("ip_address", { length: 64 }),
    userAgent: text("user_agent"),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index("idx_sessions_user").on(t.userId)],
);

// 7. 大堂常用小程序收藏表
export const miniappFavorites = pgTable(
  "miniapp_favorites",
  {
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    appSlug: varchar("app_slug", { length: 64 }).notNull(),
    sortOrder: integer("sort_order").notNull().default(0),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [primaryKey({ columns: [t.userId, t.appSlug] })],
);

// 8. 免写后台通用存储 A：键值配置表（NULLS NOT DISTINCT 唯一槽位 + scope/owner CHECK 约束）
export const miniappKv = pgTable(
  "miniapp_kv",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    appSlug: varchar("app_slug", { length: 64 }).notNull(),
    scope: varchar("scope", { length: 16 }).$type<"user" | "shared" | "app">().notNull(),
    ownerUserId: uuid("owner_user_id").references(() => users.id, { onDelete: "cascade" }),
    key: varchar("key", { length: 128 }).notNull(),
    value: jsonb("value").notNull(),
    version: integer("version").notNull().default(1),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    unique("uq_miniapp_kv_slot").on(t.appSlug, t.scope, t.ownerUserId, t.key).nullsNotDistinct(),
    index("idx_miniapp_kv_prefix").on(
      t.appSlug,
      t.scope,
      t.ownerUserId,
      sql`${t.key} text_pattern_ops`,
    ),
    check(
      "chk_miniapp_kv_scope_owner",
      sql`((${t.scope} IN ('app', 'shared') AND ${t.ownerUserId} IS NULL) OR (${t.scope} = 'user' AND ${t.ownerUserId} IS NOT NULL))`,
    ),
  ],
);

// 9. 免写后台通用存储 B：成员共享结构化集合表（JSONB + GIN 索引 + 持久化 accessPolicy）
export const miniappRecords = pgTable(
  "miniapp_records",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    appSlug: varchar("app_slug", { length: 64 }).notNull(),
    collection: varchar("collection", { length: 64 }).notNull(),
    data: jsonb("data").$type<Record<string, unknown>>().notNull(),
    accessPolicy: varchar("access_policy", { length: 16 })
      .$type<"private" | "members_read" | "members_write">()
      .notNull()
      .default("members_read"),
    createdBy: uuid("created_by")
      .notNull()
      .references(() => users.id),
    updatedBy: uuid("updated_by")
      .notNull()
      .references(() => users.id),
    version: integer("version").notNull().default(1),
    idempotencyKey: varchar("idempotency_key", { length: 128 }),
    idempotencyHash: char("idempotency_hash", { length: 64 }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index("idx_records_app_col_created").on(t.appSlug, t.collection, t.createdAt, t.id),
    index("idx_records_data_gin").using("gin", t.data),
    index("idx_records_app_col_updated").on(t.appSlug, t.collection, t.updatedAt, t.id),
    uniqueIndex("uq_miniapp_records_idempotency")
      .on(t.appSlug, t.collection, t.createdBy, t.idempotencyKey)
      .where(sql`${t.idempotencyKey} IS NOT NULL`),
    check(
      "chk_miniapp_records_access_policy",
      sql`${t.accessPolicy} IN ('private', 'members_read', 'members_write')`,
    ),
  ],
);

export const miniappConsents = pgTable(
  "miniapp_consents",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    appSlug: varchar("app_slug", { length: 64 }).notNull(),
    scopeKind: varchar("scope_kind", { length: 16 }).$type<"net" | "commands">().notNull(),
    policyHash: char("policy_hash", { length: 64 }).notNull(),
    policySnapshot: jsonb("policy_snapshot").notNull(),
    decision: varchar("decision", { length: 16 }).$type<"granted" | "revoked">().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    unique("uq_miniapp_consents_user_app_scope").on(t.userId, t.appSlug, t.scopeKind),
    check("chk_miniapp_consents_scope_kind", sql`${t.scopeKind} IN ('net', 'commands')`),
    check("chk_miniapp_consents_decision", sql`${t.decision} IN ('granted', 'revoked')`),
  ],
);

export const miniappEgressAudit = pgTable(
  "miniapp_egress_audit",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    appSlug: varchar("app_slug", { length: 64 }).notNull(),
    endpointId: varchar("endpoint_id", { length: 64 }).notNull(),
    origin: text("origin").notNull(),
    method: varchar("method", { length: 16 }).notNull(),
    statusCode: integer("status_code"),
    reqBytes: integer("req_bytes").notNull().default(0),
    resBytes: integer("res_bytes").notNull().default(0),
    durationMs: integer("duration_ms").notNull().default(0),
    outcome: varchar("outcome", { length: 32 }).notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index("idx_miniapp_egress_audit_user_app").on(t.userId, t.appSlug, sql`${t.createdAt} DESC`),
  ],
);

// 10. 受控文件托管表
export const files = pgTable("files", {
  id: uuid("id").defaultRandom().primaryKey(),
  uploaderId: uuid("uploader_id")
    .notNull()
    .references(() => users.id),
  appSlug: varchar("app_slug", { length: 64 }).notNull().default("shell"),
  originalName: varchar("original_name", { length: 255 }).notNull(),
  mimeType: varchar("mime_type", { length: 100 }).notNull(),
  sizeBytes: integer("size_bytes").notNull(),
  width: integer("width"),
  height: integer("height"),
  storagePath: varchar("storage_path", { length: 512 }).notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

// Independent activity feed
export const activityEvents = pgTable(
  "activity_events",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    actorId: uuid("actor_id")
      .notNull()
      .references(() => users.id),
    appSlug: varchar("app_slug", { length: 64 }).notNull(),
    eventType: varchar("event_type", { length: 32 }).$type<"app_updated" | "milestone">().notNull(),
    summary: varchar("summary", { length: 280 }).notNull(),
    payload: jsonb("payload").$type<Record<string, unknown> | null>(),
    commentId: uuid("comment_id"),
    deletedAt: timestamp("deleted_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index("idx_activity_created").on(t.createdAt, t.id)],
);

const owner = () =>
  uuid("owner_user_id")
    .notNull()
    .references(() => users.id, { onDelete: "cascade" });
const created = () => timestamp("created_at", { withTimezone: true }).notNull().defaultNow();
export const miniappSandboxPartitions = pgTable(
  "miniapp_sandbox_partitions",
  {
    partitionKey: varchar("partition_key", { length: 64 }).primaryKey(),
    ownerUserId: owner(),
    targetSlug: varchar("target_slug", { length: 64 }).notNull(),
    generation: integer("generation").notNull().default(1),
    createdAt: created(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    unique("uq_sandbox_target").on(t.ownerUserId, t.targetSlug),
    check("sandbox_key", sql`${t.partitionKey} ~ '^sbx-[0-9a-f]{32}$'`),
  ],
);
const partition = () =>
  varchar("partition_key", { length: 64 })
    .notNull()
    .references(() => miniappSandboxPartitions.partitionKey, { onDelete: "cascade" });
export const sandboxClearOperations = pgTable(
  "sandbox_clear_operations",
  {
    opId: varchar("op_id", { length: 64 }).primaryKey(),
    partitionKey: partition(),
    ownerUserId: owner(),
    clearedGeneration: integer("cleared_generation").notNull(),
    newGeneration: integer("new_generation").notNull(),
    deletedFileIds: jsonb("deleted_file_ids").$type<string[]>().notNull(),
    completedAt: timestamp("completed_at", { withTimezone: true }),
    createdAt: created(),
  },
  (t) => [unique("uq_sandbox_generation").on(t.partitionKey, t.clearedGeneration)],
);
export const sandboxPendingFileDeletes = pgTable(
  "sandbox_pending_file_deletes",
  {
    fileId: uuid("file_id").primaryKey(),
    opId: varchar("op_id", { length: 64 })
      .notNull()
      .references(() => sandboxClearOperations.opId, { onDelete: "cascade" }),
    partitionKey: partition(),
    ownerUserId: owner(),
    storagePath: varchar("storage_path", { length: 512 }).notNull(),
    mimeType: varchar("mime_type", { length: 100 }).notNull(),
    createdAt: created(),
  },
  (t) => [index("idx_pending_op").on(t.opId)],
);
