import { sql } from "drizzle-orm";
import {
  boolean,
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

// 1. 成员表（映射 Better Auth 核心 user 语义，统一内部用户名准入）
export const users = pgTable("users", {
  id: uuid("id").defaultRandom().primaryKey(),
  username: varchar("username", { length: 32 }).notNull().unique(),
  displayName: varchar("display_name", { length: 48 }).notNull(),
  email: varchar("email", { length: 120 }).notNull().unique(),
  image: text("image"),
  emailVerified: boolean("email_verified").notNull().default(true),
  avatarFileId: uuid("avatar_file_id"),
  role: varchar("role", { length: 16 }).$type<"admin" | "member">().notNull().default("member"),
  isActive: boolean("is_active").notNull().default(true),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
});

// 2. 认证账号凭证表（统一存储 Argon2id 密码哈希，关联 users.id）
export const accounts = pgTable(
  "accounts",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    accountId: varchar("account_id", { length: 128 }).notNull(),
    providerId: varchar("provider_id", { length: 64 }).notNull().default("credential"),
    accessToken: text("access_token"),
    refreshToken: text("refresh_token"),
    idToken: text("id_token"),
    accessTokenExpiresAt: timestamp("access_token_expires_at", { withTimezone: true }),
    refreshTokenExpiresAt: timestamp("refresh_token_expires_at", { withTimezone: true }),
    scope: text("scope"),
    passwordHash: text("password_hash"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [unique("uq_accounts_provider_user").on(t.providerId, t.userId)],
);

// 3. 会话表（生产仅使用 HttpOnly Cookie，30 天有效期 + 7 天滑动续期）
export const sessions = pgTable(
  "sessions",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    token: varchar("token", { length: 128 }).notNull().unique(),
    ipAddress: varchar("ip_address", { length: 64 }),
    userAgent: text("user_agent"),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index("idx_sessions_user").on(t.userId)],
);

// 4. WebAuthn 一次性挑战校验表（verification 短期挑战落点）
export const verifications = pgTable(
  "verifications",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    identifier: varchar("identifier", { length: 128 }).notNull(),
    value: text("value").notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index("idx_verifications_expires").on(t.expiresAt),
    index("idx_verifications_identifier").on(t.identifier),
  ],
);

// 5. WebAuthn Passkey 硬件密钥登记表
export const passkeys = pgTable(
  "passkeys",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    name: varchar("name", { length: 120 }).notNull().default("生物识别通行密钥"),
    credentialId: text("credential_id").notNull().unique(),
    publicKey: text("public_key").notNull(),
    counter: integer("counter").notNull().default(0),
    deviceType: varchar("device_type", { length: 32 }).notNull().default("multiDevice"),
    backedUp: boolean("backed_up").notNull().default(false),
    transports: text("transports"),
    aaguid: varchar("aaguid", { length: 64 }),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index("idx_passkeys_user").on(t.userId)],
);

// 6. 邀请码表
export const inviteCodes = pgTable("invite_codes", {
  id: uuid("id").defaultRandom().primaryKey(),
  code: varchar("code", { length: 32 }).notNull().unique(),
  note: varchar("note", { length: 120 }),
  createdBy: uuid("created_by")
    .notNull()
    .references(() => users.id),
  maxUses: integer("max_uses").notNull().default(1),
  usedCount: integer("used_count").notNull().default(0),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  revokedAt: timestamp("revoked_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
});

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
    scope: varchar("scope", { length: 16 }).$type<"user" | "app">().notNull(),
    ownerUserId: uuid("owner_user_id").references(() => users.id, { onDelete: "cascade" }),
    key: varchar("key", { length: 128 }).notNull(),
    value: jsonb("value").notNull(),
    version: integer("version").notNull().default(1),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    unique("uq_miniapp_kv_slot").on(t.appSlug, t.scope, t.ownerUserId, t.key).nullsNotDistinct(),
    check(
      "chk_miniapp_kv_scope_owner",
      sql`(${t.scope} = 'app' AND ${t.ownerUserId} IS NULL) OR (${t.scope} = 'user' AND ${t.ownerUserId} IS NOT NULL)`,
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
      .$type<"members" | "owner_only">()
      .notNull()
      .default("members"),
    createdBy: uuid("created_by")
      .notNull()
      .references(() => users.id),
    updatedBy: uuid("updated_by")
      .notNull()
      .references(() => users.id),
    version: integer("version").notNull().default(1),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    index("idx_records_app_col_created").on(t.appSlug, t.collection, t.createdAt, t.id),
    index("idx_records_data_gin").using("gin", t.data),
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

// 11. 通用评论表
export const miniappComments = pgTable(
  "miniapp_comments",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    appSlug: varchar("app_slug", { length: 64 }).notNull(),
    targetKey: varchar("target_key", { length: 128 }).notNull().default("root"),
    authorId: uuid("author_id")
      .notNull()
      .references(() => users.id),
    content: text("content").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    deletedAt: timestamp("deleted_at", { withTimezone: true }),
  },
  (t) => [index("idx_comments_app_target").on(t.appSlug, t.targetKey, t.createdAt)],
);

// 12. 通用纯 SVG 表态表（严格限定 4 种标准枚举，拒绝 Emoji 脏数据）
export const miniappReactions = pgTable(
  "miniapp_reactions",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    appSlug: varchar("app_slug", { length: 64 }).notNull(),
    targetKey: varchar("target_key", { length: 128 }).notNull().default("root"),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    reactionType: varchar("reaction_type", { length: 24 })
      .$type<"flame" | "sparkles" | "thumb_up" | "heart">()
      .notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex("uq_reaction_user").on(t.appSlug, t.targetKey, t.userId, t.reactionType),
    check(
      "chk_reaction_type",
      sql`${t.reactionType} IN ('flame', 'sparkles', 'thumb_up', 'heart')`,
    ),
  ],
);

// 13. 大堂共创动态流表（关联 commentId 支持根评论软删除后自动隐藏对应动态）
export const activityEvents = pgTable(
  "activity_events",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    actorId: uuid("actor_id")
      .notNull()
      .references(() => users.id),
    appSlug: varchar("app_slug", { length: 64 }).notNull(),
    eventType: varchar("event_type", { length: 32 })
      .$type<"app_updated" | "comment_posted" | "milestone">()
      .notNull(),
    summary: varchar("summary", { length: 280 }).notNull(),
    payload: jsonb("payload").$type<Record<string, unknown> | null>(),
    commentId: uuid("comment_id").references(() => miniappComments.id, { onDelete: "cascade" }),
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
