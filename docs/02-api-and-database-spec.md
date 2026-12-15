# Daydream Hotel 后端接口文档与 PostgreSQL 数据模型规范

- **文档编号**：`DH-SPEC-02`
- **版本**：`v2.0.0`
- **服务端技术栈**：`Hono` + `@hono/zod-openapi` + `Scalar` + `Better Auth` + `Drizzle ORM` + `PostgreSQL 17`

---

## 1. 接口全局约定

### 1.1 基础路径与在线交互文档

工程最低兼容 `Node >= 22`，构建与生产镜像采用 `Node 24`。生产默认 `ENABLE_API_DOCS=false`，下列两个文档端点均不注册。显式设置 `ENABLE_API_DOCS=true` 并重启后，成员仍须提供有效会话。开发环境默认启用，同样需要鉴权。

- **API 根路径**：`/api/v1`
- **OpenAPI 3.1 描述文件**：`GET /api/openapi.json`（仅登录后可访问）
- **可视化在线调试文档**：`GET /api/docs`（基于 `@scalar/hono-api-reference` 自动根据路由 Zod Schema 实时生成，无需手工维护 Swagger YAML）
- **数据编码与时间格式**：请求与响应统一采用 `application/json; charset=utf-8`（文件上传使用 `multipart/form-data`）；所有时间字段统一采用 **ISO 8601 UTC 字符串**（如 `"2026-12-11T13:30:00.000Z"`），前端按本地时区渲染。

### 1.2 认证凭证传递

平台使用独立 OIDC 身份源。Web 会话仅接受同源 Cookie，原生会话仅接受带专用客户端标记的 Bearer 请求。禁止混合凭据。除精确的本机健康检查外，生产 API 必须通过受信代理。

### 1.3 统一响应信封（Response Envelope）

业务接口（文件流下载接口除外）均返回统一的顶层 JSON 结构，方便 `@daydream/sdk` 统一拦截解包：

```json
// 1. 单资源或写操作成功响应 (HTTP 200 / 201)
{
  "ok": true,
  "data": {
    "id": "0193b5e0-7c4a-7000-8a12-9f01b2c3d4e5",
    "createdAt": "2026-12-11T13:30:00.000Z"
  }
}
```

```json
// 2. 游标分页列表成功响应 (HTTP 200)
{
  "ok": true,
  "data": [],
  "meta": {
    "nextCursor": "2026-12-10T09:12:00.000Z_0193b111",
    "hasMore": true
  }
}
```

```json
// 3. 错误响应 (HTTP 4xx / 5xx)
{
  "ok": false,
  "error": {
    "code": "CONFLICT_VERSION",
    "message": "该记录已被其他成员更新，请刷新后重试",
    "details": {
      "currentVersion": 4,
      "expectedVersion": 3
    }
  }
}
```

### 1.4 标准错误码字典

| HTTP 状态码 | 错误码 (`error.code`) | 触发场景说明 |
| --- | --- | --- |
| `400` | `VALIDATION_FAILED` | 请求参数、路径变量、过滤 AST、游标或 JSON 字段未通过 Zod Schema 校验 |
| `400` | `INVALID_INSTANCE_TOPOLOGY` | 实例拓扑配置不合规 |
| `401` | `AUTH_REQUIRED` | 未携带会话凭证、会话已过期或账号已被停用 |
| `401` | `NATIVE_PROOF_REPLAYED` | 原生证明被重放 |
| `401` | `STALE_PRE_DEACTIVATION_PROOF` | 停用前证明已过期 |
| `401` | `TOKEN_PAIR_MISMATCH` | 令牌对不匹配 |
| `403` | `FORBIDDEN_ROLE` | 普通 `member` 调用仅 `admin` 可用的接口，或越权修改/删除他人记录或变更访问策略 |
| `403` | `INVITE_INVALID` | 邀请码不存在、已过期、已被作废或已达最大使用次数 |
| `403` | `INVITE_TARGET_MISMATCH` | 邀请绑定的身份主体不匹配 |
| `403` | `FORBIDDEN_BROWSER_CONTEXT` | 浏览器上下文调用原生专用入口 |
| `403` | `RECIPIENT_REVOKED` | 接收方已被撤销 |
| `403` | `SHARE_FORBIDDEN_UNPUBLISHED` | 未发布小程序禁止分享 |
| `403` | `PERMISSION_DENIED` | 缺少所需能力令牌或手势不足 |
| `404` | `RESOURCE_NOT_FOUND` | 目标小程序记录、评论或文件不存在，或按 ACL 对当前成员不可见 |
| `409` | `CONFLICT_VERSION` | 通用存储更新时传入的 `expectedVersion` 与数据库当前版本不一致（并发写冲突），或 `ifAbsent`/`expectedVersion: 0` 首次创建冲突 |
| `409` | `DUPLICATE_ENTRY` | 用户名已被占用，或同一唯一键重复创建 |
| `409` | `CURSOR_EXPIRED_RECALIBRATE` | 游标过期，需要重新校准分页 |
| `409` | `IDEMPOTENCY_CONFLICT` | 幂等键已被用于不同的记录内容 |
| `409` | `SANDBOX_RESET` | 沙盒分区代次已变更，旧代次的请求被拒绝，客户端须刷新后重试 |
| `409` | `EPOCH_STALE`、`ROSTER_STALE`、`RATCHET_GAP_EXCEEDED`、`PREKEY_EXHAUSTED_AWAIT_REPLENISH`、`AMBIGUOUS_OR_MISSING_PRODUCER_JOB` | 身份、名录、加密会话或生产任务状态冲突 |
| `410` | `DEPRECATED_COMMENT_DRAWER` | 旧版评论抽屉调用已弃用 |
| `413` | `PAYLOAD_TOO_LARGE` | 普通正文 262144 字节，存储写正文 327680 字节，业务 JSONB 值 262144 字节，上传另计。网关原生 413 不含应用信封 |
| `429` | `RATE_LIMITED` | 超过限流或订阅数量上限，`Retry-After` 为至少 1 秒的整数，上传排队已满时为 3 |
| `500` | `INTERNAL_ERROR` | 未预期异常返回通用提示和 `error.details.requestId`。全局异常日志仅输出 `[API_ERROR][requestId=<UUID>]`，不记录异常原文、堆栈、凭证或敏感明文 |
| `503` | `REVOCATION_INCOMPLETE` | 身份源或代码托管回执未齐，返回原待确认单 |
| `507` | `INSUFFICIENT_STORAGE`、`THUMBNAIL_QUOTA_EXCEEDED`、`RECORD_QUOTA_EXCEEDED` | 存储空间、缩略图配额或集合记录数量达到上限 |

身份入口按来源地址每 5 分钟限 60 次，账号登录每 5 分钟限 12 次，邀请注册每 10 分钟限 5 次，口令修改每 10 分钟限 8 次，Passkey 每 5 分钟限 20 次，上传每 5 分钟限 30 次；存储写入每用户每小程序每分钟限 120 次，授权同意写入每分钟限 30 次，出口审计写入每分钟限 120 次，大堂广播每 10 分钟限 10 次。每组固定窗口（或令牌桶）最多保留 4096 个 SHA-256 键，超限返回 `RATE_LIMITED` 与 `error.details.retryAfterSeconds`。

---

## 2. PostgreSQL 17 数据模型规范（Drizzle ORM）

### 2.1 核心实体关系图

```mermaid
erDiagram
  users ||--o{ invite_codes : "creates"
  users ||--o{ miniapp_favorites : "pins"
  users ||--o{ miniapp_kv : "owns"
  users ||--o{ miniapp_records : "creates"
  users ||--o{ files : "uploads"
  users ||--o{ miniapp_comments : "authors"
  users ||--o{ miniapp_reactions : "toggles"
  users ||--o{ activity_events : "triggers"
  users ||--o{ miniapp_consents : "grants"
  users ||--o{ miniapp_egress_audit : "logs"

  users {
    uuid id PK
    varchar username UK
    varchar display_name
    uuid avatar_file_id
    varchar role "admin | member"
    boolean is_active
    timestamptz created_at
  }

  invite_codes {
    uuid id PK
    varchar code UK
    uuid created_by FK
    int max_uses
    int used_count
    timestamptz expires_at
    timestamptz revoked_at
  }

  miniapp_favorites {
    uuid user_id PK,FK
    varchar app_slug PK
    int sort_order
    timestamptz created_at
  }

  miniapp_kv {
    uuid id PK
    varchar app_slug
    varchar scope "user | shared | app"
    uuid owner_user_id FK "nullable when scope=shared|app"
    varchar key
    jsonb value
    int version
    timestamptz updated_at
  }

  miniapp_records {
    uuid id PK
    varchar app_slug
    varchar collection
    jsonb data
    varchar access_policy "private | members_read | members_write"
    uuid created_by FK
    uuid updated_by FK
    int version
    varchar idempotency_key
    char idempotency_hash
    timestamptz created_at
    timestamptz updated_at
  }

  miniapp_consents {
    uuid id PK
    uuid user_id FK
    varchar app_slug
    varchar scope_kind "net | commands"
    char policy_hash
    jsonb policy_snapshot
    varchar decision "granted | revoked"
    timestamptz updated_at
  }

  miniapp_egress_audit {
    uuid id PK
    uuid user_id FK
    varchar app_slug
    varchar endpoint_id
    text origin
    varchar method
    int status_code
    int req_bytes
    int res_bytes
    int duration_ms
    varchar outcome
    timestamptz created_at
  }

  files {
    uuid id PK
    uuid uploader_id FK
    varchar app_slug
    varchar original_name
    varchar mime_type
    int size_bytes
    varchar storage_path
    timestamptz created_at
  }

  miniapp_comments {
    uuid id PK
    varchar app_slug
    varchar target_key
    uuid author_id FK
    text content
    timestamptz created_at
    timestamptz deleted_at
  }

  miniapp_reactions {
    uuid id PK
    varchar app_slug
    varchar target_key
    uuid user_id FK
    varchar reaction_type "flame | sparkles | thumb_up | heart"
    timestamptz created_at
  }

  activity_events {
    uuid id PK
    uuid actor_id FK
    varchar app_slug
    varchar event_type
    varchar summary
    jsonb payload
    timestamptz created_at
  }
```

### 2.2 Drizzle Schema 核心表定义参考（`apps/api/src/db/schema/`）

身份、会话、授权与配额表由迁移 0003 管理。下文描述平台业务表。

```typescript
import {
  pgTable, uuid, varchar, text, integer, boolean, timestamp, jsonb, index, uniqueIndex, unique, check, char, primaryKey, sql
} from 'drizzle-orm/pg-core';

// 1. 成员表
export const users = pgTable('users', {
  id: uuid('id').defaultRandom().primaryKey(),
  username: varchar('username', { length: 32 }).notNull().unique(),
  displayName: varchar('display_name', { length: 48 }).notNull(),
  avatarFileId: uuid('avatar_file_id'),
  role: varchar('role', { length: 16 }).$type<'admin' | 'member'>().notNull().default('member'),
  isActive: boolean('is_active').notNull().default(true),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

// 2. 邀请码表
export const inviteCodes = pgTable('invite_codes', {
  id: uuid('id').defaultRandom().primaryKey(),
  code: varchar('code', { length: 32 }).notNull().unique(),
  note: varchar('note', { length: 120 }),
  createdBy: uuid('created_by').notNull().references(() => users.id),
  maxUses: integer('max_uses').notNull().default(1),
  usedCount: integer('used_count').notNull().default(0),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

// 3. 大堂常用小程序收藏表
export const miniappFavorites = pgTable('miniapp_favorites', {
  userId: uuid('user_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  appSlug: varchar('app_slug', { length: 64 }).notNull(),
  sortOrder: integer('sort_order').notNull().default(0),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  primaryKey({ columns: [t.userId, t.appSlug] }),
]);

// 4. 免写后台通用存储 A：键值配置表（个人偏好、成员共享或应用全局单例状态）
export const miniappKv = pgTable('miniapp_kv', {
  id: uuid('id').defaultRandom().primaryKey(),
  appSlug: varchar('app_slug', { length: 64 }).notNull(),
  scope: varchar('scope', { length: 16 }).$type<'user' | 'shared' | 'app'>().notNull(),
  ownerUserId: uuid('owner_user_id').references(() => users.id, { onDelete: 'cascade' }),
  key: varchar('key', { length: 128 }).notNull(),
  value: jsonb('value').notNull(),
  version: integer('version').notNull().default(1),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  unique('uq_miniapp_kv_slot').on(t.appSlug, t.scope, t.ownerUserId, t.key).nullsNotDistinct(),
  index('idx_miniapp_kv_prefix').on(t.appSlug, t.scope, t.ownerUserId, sql`${t.key} text_pattern_ops`),
  check(
    'chk_miniapp_kv_scope_owner',
    sql`((${t.scope} IN ('app', 'shared') AND ${t.ownerUserId} IS NULL) OR (${t.scope} = 'user' AND ${t.ownerUserId} IS NOT NULL))`,
  ),
]);

// 5. 免写后台通用存储 B：成员共享结构化集合表（JSONB + GIN 索引 + ACL + 幂等键）
export const miniappRecords = pgTable('miniapp_records', {
  id: uuid('id').defaultRandom().primaryKey(),
  appSlug: varchar('app_slug', { length: 64 }).notNull(),
  collection: varchar('collection', { length: 64 }).notNull(),
  data: jsonb('data').$type<Record<string, unknown>>().notNull(),
  accessPolicy: varchar('access_policy', { length: 16 })
    .$type<'private' | 'members_read' | 'members_write'>()
    .notNull()
    .default('members_read'),
  createdBy: uuid('created_by').notNull().references(() => users.id),
  updatedBy: uuid('updated_by').notNull().references(() => users.id),
  version: integer('version').notNull().default(1),
  idempotencyKey: varchar('idempotency_key', { length: 128 }),
  idempotencyHash: char('idempotency_hash', { length: 64 }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  index('idx_records_app_col_created').on(t.appSlug, t.collection, t.createdAt, t.id),
  index('idx_records_data_gin').using('gin', t.data),
  index('idx_records_app_col_updated').on(t.appSlug, t.collection, t.updatedAt, t.id),
  uniqueIndex('uq_miniapp_records_idempotency')
    .on(t.appSlug, t.collection, t.createdBy, t.idempotencyKey)
    .where(sql`${t.idempotencyKey} IS NOT NULL`),
  check(
    'chk_miniapp_records_access_policy',
    sql`${t.accessPolicy} IN ('private', 'members_read', 'members_write')`,
  ),
]);

// 5.1 小程序授权同意表（网络出口与计算命令，按用户 + 小程序 + 作用域唯一）
export const miniappConsents = pgTable('miniapp_consents', {
  id: uuid('id').defaultRandom().primaryKey(),
  userId: uuid('user_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  appSlug: varchar('app_slug', { length: 64 }).notNull(),
  scopeKind: varchar('scope_kind', { length: 16 }).$type<'net' | 'commands'>().notNull(),
  policyHash: char('policy_hash', { length: 64 }).notNull(),
  policySnapshot: jsonb('policy_snapshot').notNull(),
  decision: varchar('decision', { length: 16 }).$type<'granted' | 'revoked'>().notNull(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  unique('uq_miniapp_consents_user_app_scope').on(t.userId, t.appSlug, t.scopeKind),
  check('chk_miniapp_consents_scope_kind', sql`${t.scopeKind} IN ('net', 'commands')`),
  check('chk_miniapp_consents_decision', sql`${t.decision} IN ('granted', 'revoked')`),
]);

// 5.2 小程序出口审计表（只保存元数据，不保存请求/响应正文）
export const miniappEgressAudit = pgTable('miniapp_egress_audit', {
  id: uuid('id').defaultRandom().primaryKey(),
  userId: uuid('user_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  appSlug: varchar('app_slug', { length: 64 }).notNull(),
  endpointId: varchar('endpoint_id', { length: 64 }).notNull(),
  origin: text('origin').notNull(),
  method: varchar('method', { length: 16 }).notNull(),
  statusCode: integer('status_code'),
  reqBytes: integer('req_bytes').notNull().default(0),
  resBytes: integer('res_bytes').notNull().default(0),
  durationMs: integer('duration_ms').notNull().default(0),
  outcome: varchar('outcome', { length: 32 }).notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  index('idx_miniapp_egress_audit_user_app').on(t.userId, t.appSlug, sql`${t.createdAt} DESC`),
]);

// 6. 受控文件托管表
export const files = pgTable('files', {
  id: uuid('id').defaultRandom().primaryKey(),
  uploaderId: uuid('uploader_id').notNull().references(() => users.id),
  appSlug: varchar('app_slug', { length: 64 }).notNull().default('shell'),
  originalName: varchar('original_name', { length: 255 }).notNull(),
  mimeType: varchar('mime_type', { length: 100 }).notNull(),
  sizeBytes: integer('size_bytes').notNull(),
  width: integer('width'),
  height: integer('height'),
  storagePath: varchar('storage_path', { length: 512 }).notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

// 7. 通用评论表
export const miniappComments = pgTable('miniapp_comments', {
  id: uuid('id').defaultRandom().primaryKey(),
  appSlug: varchar('app_slug', { length: 64 }).notNull(),
  targetKey: varchar('target_key', { length: 128 }).notNull().default('root'),
  authorId: uuid('author_id').notNull().references(() => users.id),
  content: text('content').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  deletedAt: timestamp('deleted_at', { withTimezone: true }),
}, (t) => [
  index('idx_comments_app_target').on(t.appSlug, t.targetKey, t.createdAt),
]);

// 8. 通用纯 SVG 表态表（严格限定 4 种标准枚举，拒绝 Emoji 脏数据）
export const miniappReactions = pgTable('miniapp_reactions', {
  id: uuid('id').defaultRandom().primaryKey(),
  appSlug: varchar('app_slug', { length: 64 }).notNull(),
  targetKey: varchar('target_key', { length: 128 }).notNull().default('root'),
  userId: uuid('user_id').notNull().references(() => users.id, { onDelete: 'cascade' }),
  reactionType: varchar('reaction_type', { length: 24 })
    .$type<'flame' | 'sparkles' | 'thumb_up' | 'heart'>()
    .notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  uniqueIndex('uq_reaction_user').on(t.appSlug, t.targetKey, t.userId, t.reactionType),
]);

// 9. 大堂共创动态流表
export const activityEvents = pgTable('activity_events', {
  id: uuid('id').defaultRandom().primaryKey(),
  actorId: uuid('actor_id').notNull().references(() => users.id),
  appSlug: varchar('app_slug', { length: 64 }).notNull(),
  eventType: varchar('event_type', { length: 32 })
    .$type<'app_updated' | 'comment_posted' | 'milestone'>()
    .notNull(),
  summary: varchar('summary', { length: 280 }).notNull(),
  payload: jsonb('payload'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  index('idx_activity_created').on(t.createdAt),
]);
```

> [!NOTE]
> 当 `miniapp_kv.scope` 为 `'app'` 或 `'shared'` 时，`owner_user_id` 为 `NULL`；仅 `scope = 'user'` 时指向当前成员。`chk_miniapp_kv_scope_owner` 约束保证作用域与所有者一致。迁移脚本对 `uq_miniapp_kv_slot` 唯一约束启用 `NULLS NOT DISTINCT (app_slug, scope, owner_user_id, key)`，确保应用级全局键和成员共享键严格唯一；`idx_miniapp_kv_prefix` 为 `scope/prefix` 键列表查询提供前缀索引。`miniapp_records` 的 `access_policy` 默认 `members_read`，`uq_miniapp_records_idempotency` 仅在 `idempotency_key IS NOT NULL` 时生效；迁移 `0006` 同时建立 `miniapp_consents` 与 `miniapp_egress_audit` 表。

---

## 3. 四大底座模块接口规范

### 3.1 身份、成员与快照

- `GET /api/v1/auth/instance` 提供实例标识、三个 HTTPS 源、完整 issuer 和注册策略。Web 从 `GET /api/v1/auth/oidc/login` 顶层跳转。`GET /api/v1/auth/oidc/callback` 一次核销事务，校验授权码、PKCE 和 nonce 后设置 `__Host-dh_session`。登录事务 300 秒，平台会话滑动 7 天，绝对 30 天。
- `POST /api/v1/auth/native/session` 仅接收 `instanceId`、`idToken`、`accessToken`。必须携带 `X-Daydream-Client: native-rust/2`，严禁浏览器来源头。两枚 JWT 同时验签配对，实时内省后一次兑换。
- `GET /api/v1/auth/me` 返回当前成员信息。Web 写请求带精确 Origin 及响应头提供的 `X-Daydream-CSRF`。`POST /api/v1/auth/logout` 销毁当前会话。`GET /api/v1/members` 列出活动成员。`PATCH /api/v1/members/me` 仅更新显示名和头像文件。
- 管理员以 `POST /api/v1/invites` 指定 `targetHint`、`purpose` 和可选 `expiresInHours`。目标是完整 OIDC 主体。原始码只返回一次。`GET /api/v1/invites` 读取状态，`DELETE /api/v1/invites/:id` 撤回。用户在登录页提交邀请码，授权成功后按主体原子核销。
- `POST /api/v1/admin/users/:userId/deactivate` 停用并撤销全部会话。节点、身份源或代码托管回执未齐时返回 503 和 `REVOCATION_INCOMPLETE`，在 `error.details` 读取原单。重试不会重复推进纪元。`POST /api/v1/admin/users/:userId/reactivate` 在撤权完成后按身份源读回结果复启。
- `POST /api/v1/snapshots/grants` 接受独立的字段与附件白名单。维护者通过 `GET /api/v1/snapshots/:id` 获得只读基线、副本和附件新标识，`PUT /api/v1/snapshots/:id/copy` 仅更新副本。`POST /api/v1/snapshots/:id/reset` 使用 UUID 格式的 `Idempotency-Key`。撤回使用 `DELETE /api/v1/snapshots/grants/:id`。最长授权 7 天，读取与每块附件下载均复核权限。

### 3.2 模块二：小程序目录与免写后台通用 JSONB 存储

#### 1) 大堂个人常用收藏同步
小程序清单由发布工具独立生成，宿主使用鉴权接口读取。收藏排序与互动摘要仅聚合正式数据。
- `GET /api/v1/miniapps/lobby-meta`：一次性返回当前用户的收藏 `appSlug[]` 列表，以及各小程序的评论总数与 4 类 SVG 表态聚合计数（避免大堂渲染 N+1 请求）。
- `POST /api/v1/miniapps/:appSlug/favorite`：切换收藏状态 `{ "pinned": true }`。

#### 2) 通用键值存储 v2（KV API — 个人偏好、成员共享或应用全局单例状态）
KV 支持 `scope=user|shared|app`。`scope=user` 以当前成员为所有者；`scope=shared` 与 `scope=app` 的 `owner_user_id` 为空。所有成员可读写 `user` 与 `shared` 作用域，`app` 作用域所有成员可读，但仅 `admin` 可写入或删除。键名 1 至 128 字符，匹配 `^[a-zA-Z0-9_:.-]+$`，不能为 `.` 或 `..`。
- **键列表**：`GET /api/v1/storage/:appSlug/kv?scope=user|shared|app&prefix=&limit=&cursor=`
  - `limit` 默认 50、最大 100；`prefix` 最长 128；`cursor` 最长 2048。按 `key` 升序 keyset 分页，返回 `{ ok: true, data: [{ key, version, updatedAt }], meta: { nextCursor, hasMore } }`。
- **读取键值**：`GET /api/v1/storage/:appSlug/kv/:key?scope=user|shared|app`
  - 若键尚不存在，返回 `200` 及 `{ "ok": true, "data": { "value": null, "version": 0 } }`，避免首次读取产生大量 404。
- **写入键值**：`PUT /api/v1/storage/:appSlug/kv/:key`
  - 存储写请求与集合 `POST`、`PATCH`、`batch` 均允许 327680 字节（320 KiB）传输正文。业务值、规范化 `data`、合并结果分别按紧凑 JSON 的 UTF-8 长度限制 256 KiB。传输超限 `details.layer` 为 `transport`，业务超限包含 `sizeBytes`。
  ```json
  {
    "scope": "shared",
    "value": { "spicyLevel": "mild", "excludeCoriander": true },
    "expectedVersion": 1
  }
  ```
  - 传入 `expectedVersion` 时执行 CAS 乐观锁更新，版本不一致返回 `409 CONFLICT_VERSION` 并携带 `details.currentVersion` 与 `details.expectedVersion`。
  - 传入 `ifAbsent: true`（或 `expectedVersion: 0`）时仅允许在键不存在时首次创建，已存在返回 `409 CONFLICT_VERSION`；`ifAbsent` 不能与除 `0` 以外的 `expectedVersion` 同时使用。
  - 省略 `expectedVersion` 与 `ifAbsent` 时执行原子 Upsert 覆盖写入，成功返回最新 `value`、`version` 与 `updatedAt`。
- **删除键值**：`DELETE /api/v1/storage/:appSlug/kv/:key?scope=user|shared|app`，返回 `{ deleted: boolean }`。

#### 3) 通用结构化共享集合 v2（Collections API — 餐厅池、AA 账单、投票项、灵感卡片等列表数据）
- **访问策略 ACL**：每条记录持久化 `accessPolicy`，创建默认 `members_read`，可通过创建或更新请求的 `access` 字段设置：
  - `private`：仅创建者与 `admin` 可读、改、删；其他成员读取单条记录返回 404，列表中不可见。
  - `members_read`：所有成员可读；仅创建者与 `admin` 可修改、删除、变更访问策略，其他成员写操作返回 403 `FORBIDDEN_ROLE`。
  - `members_write`：所有成员可读且可修改 `data`（自动记录 `updated_by`）；仅创建者与 `admin` 可删除或变更访问策略。
- **查询集合列表**：`GET /api/v1/storage/:appSlug/collections/:collection`
  - **查询参数**：
    - `limit`：默认 `50`，最大 `200`
    - `cursor`：v2 不透明游标令牌（base64url JSON，含 `v: 2`、`orderBy`、`sortType`、`order`、`val`、`isNull`、`id`，最长 2048 字符），绑定当前排序参数
    - `order`：`desc`（默认）或 `asc`
    - `orderBy`：`createdAt`、`updatedAt` 或 `data.<field>`（最多 3 段）
    - `sortType`：`string`（默认）或 `number`
    - `filter`：URL 编码的 JSON 过滤 AST，序列化后不超过 8 KiB、顶层最多 16 个条件、字段路径最多 3 段
    - `mineOnly`：`true` 时仅筛选 `created_by = 当前用户` 的记录
  - **过滤操作符**：`$eq`、`$ne`、`$in`（数组最多 50 项）、`$gt`、`$gte`、`$lt`、`$lte`（仅同类型数值或字符串比较）、`$exists`（布尔值）。普通标量与未含 `$` 的对象按隐式相等匹配；禁止混合 `$` 与非 `$` 键。后端以参数化 JSONB 提取和比较编译，严禁拼接原始 SQL 字符串。例如：`?filter={"category":"hotpot","weight":{"$gte":2}}`
  - **排序与游标**：按 `data.*` 排序时缺失、`null` 或类型不匹配字段始终 `NULLS LAST`，并以 `id` 在相同方向稳定排序；游标与当前 `orderBy`/`sortType`/`order` 不一致或格式非法返回 `400 VALIDATION_FAILED`。
  - **响应示例**：
    ```json
    {
      "ok": true,
      "data": [
        {
          "id": "0193b5f2-1122-7000-9abc-001122334455",
          "appSlug": "tea-time",
          "collection": "dishes",
          "data": {
            "name": "潮汕手切牛肉火锅",
            "category": "hotpot",
            "weight": 2
          },
          "accessPolicy": "members_read",
          "createdBy": { "id": "...", "displayName": "成员甲", "avatarUrl": null },
          "updatedBy": { "id": "...", "displayName": "成员甲", "avatarUrl": null },
          "version": 1,
          "createdAt": "2026-12-11T12:00:00.000Z",
          "updatedAt": "2026-12-11T12:00:00.000Z"
        }
      ],
      "meta": { "nextCursor": null, "hasMore": false }
    }
    ```
- **统计集合数量**：`GET /api/v1/storage/:appSlug/collections/:collection/count?filter=&mineOnly=`，复用过滤 AST、`mineOnly` 与读 ACL，返回 `{ count }`。
- **增量变更查询**：`GET /api/v1/storage/:appSlug/collections/:collection/changes?since=<ISO8601>&limit=`，`limit` 默认 50、最大 100，按 `updatedAt` 升序返回 `{ ok: true, data: [{ recordId, version, updatedAt }], meta: { serverTime } }`，按读 ACL 过滤。
- **实时事件流**：`GET /api/v1/storage/:appSlug/collections/:collection/events` 为成员鉴权 SSE 端点，`Content-Type: text/event-stream`，约每 25 秒发送 `: ping` 心跳；事件负载为 `{ type, recordId, version, updatedAt }`。每成员最多 8 条并发订阅、实例总量上限 1024，超限返回 `429 RATE_LIMITED`。小程序通过宿主 `collection.subscribe`/`collection.unsubscribe` 使用该能力，不直接访问网络。
- **读取单条记录**：`GET /api/v1/storage/:appSlug/collections/:collection/:recordId`，记录不存在或按读 ACL 不可见统一返回 `404 RESOURCE_NOT_FOUND`。
- **新增集合记录**：`POST /api/v1/storage/:appSlug/collections/:collection`
  - **请求体**：`{ "data": { "name": "街角炭火烧鸟", "weight": 1 }, "access": "members_read", "idempotencyKey": "dish-0001" }`（单条 `data` 限制 `<= 256 KiB`，`access` 可选默认 `members_read`，`idempotencyKey` 可选 1 至 128 字符且匹配 `^[A-Za-z0-9_.:-]+$`）。
  - **幂等与配额**：相同 `appSlug + collection + createdBy + idempotencyKey` 且 `data`/`access` 规范化哈希一致时返回原记录与 HTTP 200（`created: false` 语义）；内容不同返回 `409 IDEMPOTENCY_CONFLICT`。单个集合记录数上限 10000 条，超限返回 `507 RECORD_QUOTA_EXCEEDED`。新建成功返回 201 并发布 `created` 事件。
- **更新集合记录**：`PATCH /api/v1/storage/:appSlug/collections/:collection/:recordId`
  - **请求体**：
    ```json
    {
      "patch": { "weight": 3 },
      "mode": "shallow_merge",
      "access": "members_write",
      "expectedVersion": 1
    }
    ```
  - **约束**：`patch` 与 `access` 至少提供一项；`mode` 为 `shallow_merge`（默认，顶层原子合并 `data || $patch::jsonb`）或 `replace`（完整替换 `data`）；`expectedVersion` 不一致返回 `409 CONFLICT_VERSION`；每次更新版本号加一并记录 `updated_by`，提交后发布 `updated` 事件。
- **批量原子操作**：`POST /api/v1/storage/:appSlug/collections/:collection/batch`
  - **请求体**：`{ "operations": [ ... ] }`，数量 1 至 50，支持：
    - `{ "op": "create", "data": {...}, "access": "...", "idempotencyKey": "..." }`
    - `{ "op": "update", "id": "<uuid>", "patch": {...}, "mode": "shallow_merge|replace", "access": "...", "expectedVersion": 1 }`（`patch` 或 `access` 至少一项）
    - `{ "op": "delete", "id": "<uuid>", "expectedVersion": 1 }`
  - 单事务执行，任一操作失败整体回滚；返回 `{ results: [{ op, record?, created?, id?, deleted? }] }`，提交后发布对应变更事件。
- **删除集合记录**：`DELETE /api/v1/storage/:appSlug/collections/:collection/:recordId`。`private` 对非创建者/非管理员返回 404，其他策略非创建者非管理员返回 403 `FORBIDDEN_ROLE`；成功返回 `{ deleted: true }` 并发布 `deleted` 事件。

#### 4) 小程序授权同意与出口审计（SDK 2.0）
- **列出当前成员全部授权记录**：`GET /api/v1/miniapps/consents`，按 `appSlug`、`scopeKind` 排序。
- **列出指定小程序授权记录**：`GET /api/v1/miniapps/:appSlug/consents`（`appSlug` 不能为 `shell` 或沙盒分区）。
- **写入或更新授权记录**：`PUT /api/v1/miniapps/:appSlug/consents/:scopeKind`，`scopeKind` 为 `net` 或 `commands`；请求体 `{ "policyHash": "<64 位十六进制>", "policySnapshot": {...}, "decision": "granted" | "revoked" }`，`policySnapshot` 序列化后不超过 64 KiB。按 `user_id + app_slug + scope_kind` 幂等 upsert，返回包含 `appSlug`、`scope`/`scopeKind`、`decision`、`policyHash`、`policySnapshot`、`updatedAt` 的记录；每用户每小程序每分钟限 30 次写入。策略哈希变化时客户端应触发重新授权并展示端点或命令差异。
- **读取出口审计**：`GET /api/v1/miniapps/:appSlug/egress-audit`，返回当前成员对指定小程序的最近 50 条元数据记录，按创建时间倒序。
- **写入出口审计**：`POST /api/v1/miniapps/:appSlug/egress-audit`，请求体 `{ endpointId, origin, method, statusCode?, reqBytes, resBytes, durationMs, outcome }`，仅允许合法 HTTPS 源与元数据字段，不保存请求/响应正文、路径或凭据；成功后仅保留该用户与小程序最近 100 条记录，超出部分在同一事务内裁剪；每用户每小程序每分钟限 120 次写入。

---

### 3.3 模块三：受鉴权保护的图片与文件托管

1. **上传文件**：`POST /api/v1/files/upload`
   - **Content-Type**：`multipart/form-data`
   - **字段**：`file`（二进制文件）、`appSlug`（所属小程序标识，默认 `'shell'`）
   - **安全与处理策略**：
     - 单文件 1 至 25 MiB 整数配置，默认 15 MiB，multipart 额外 64 KiB。解析前 1 活跃、2 排队。GIF/WebP 最多 60 帧，累计不超过 3600 万像素，转 WebP 保留帧。
     - 严格校验魔数（Magic Bytes）与 MIME 白名单：允许 `image/jpeg`、`image/png`、`image/webp`、`image/gif`、`application/pdf`、`text/plain`、`application/json`；**严禁上传可执行脚本或 `.html` / `.svg` 富脚本文件**（防止存储型 XSS；小程序代码图标一律走源码仓库受控构建）。
     - 静态图片（JPEG/PNG）自动经 `sharp` 旋转修正方向、剥离全部相机 GPS EXIF 隐私元数据，并压缩转换为高画质 `WebP`（最长边限制 `2560px`）。
   - **响应示例**：
     ```json
     {
       "ok": true,
       "data": {
         "id": "0193b600-8899-7000-a1b2-ccddeeff0011",
         "url": "/api/v1/files/0193b600-8899-7000-a1b2-ccddeeff0011",
         "mimeType": "image/webp",
         "sizeBytes": 84210,
         "width": 1280,
         "height": 960
       }
     }
     ```
2. **受控读取文件**：`GET /api/v1/files/:fileId`
   - 鉴权流式下载使用 `X-Daydream-File` 标识文件 ID，设置 nosniff、`Cache-Control: private, no-store`。图片和 PDF 可内联，文本与 JSON 以附件返回。断流销毁底层流。
3. **删除文件**：`DELETE /api/v1/files/:fileId`（仅上传者本人或 `admin` 可删除）。
   - 成功后清除磁盘文件、文件记录及所有头像引用，再次读取返回 404。文件记录存在但实体已缺失（`ENOENT`）时仍清理记录和引用。其他磁盘删除错误返回 500，保留记录及头像引用以便重试。无权限或存储路径越界返回 403。

---

### 3.4 模块四：通用社交互动底座（评论、纯 SVG 表态与动态流）

该模块直接服务于宿主右上角 `32px` 胶囊栏、互动抽屉与大堂右侧共创动态流，小程序作者无需编写一行代码即可自动获得完整互动能力；同时支持传入可选的 `targetKey`（默认 `'root'` 代表整个小程序，传入具体记录 ID 如 `'record:0193b...'` 则可给小程序内部的某道菜或某部电影单独挂评论/点赞）。

#### 1) 获取小程序互动详情（胶囊抽屉数据源）
- **路径**：`GET /api/v1/social/apps/:appSlug/summary?targetKey=root`
- **响应示例**：
  ```json
  {
    "ok": true,
    "data": {
      "appSlug": "tea-time",
      "targetKey": "root",
      "reactions": {
        "counts": { "flame": 4, "sparkles": 2, "thumb_up": 3, "heart": 0 },
        "viewerReacted": ["flame"]
      },
      "comments": [
        {
          "id": "0193b610-0001-7000-8000-111111111111",
          "content": "已更新筛选选项。",
          "author": { "id": "...", "displayName": "成员乙", "avatarUrl": null },
          "createdAt": "2026-12-11T12:18:00.000Z"
        }
      ]
    }
  }
  ```

#### 2) 切换纯 SVG 互动表态
- **路径**：`POST /api/v1/social/apps/:appSlug/reactions/toggle`
- **请求体**（`reactionType` 严格通过 Zod `z.enum(['flame', 'sparkles', 'thumb_up', 'heart'])` 校验，传入任何 Emoji 字符直接拒绝并返回 `400 VALIDATION_FAILED`）：
  ```json
  {
    "targetKey": "root",
    "reactionType": "sparkles"
  }
  ```
- **响应**：返回切换后的最新 `counts` 与 `viewerReacted` 数组。

#### 3) 发表与删除评论
- `POST /api/v1/social/apps/:appSlug/comments`
  - **请求体**：`{ "targetKey": "root", "content": "建议下版加个抹零开关。" }`（长度 `1 ~ 1000` 字符）。
  - 发表根级评论（`targetKey = 'root'`）时，服务端在同一事务内自动向 `activity_events` 写入一条 `comment_posted` 动态。
- `DELETE /api/v1/social/comments/:commentId`（评论作者本人或 `admin` 软删除）。

#### 4) 大堂共创动态时间线
- `GET /api/v1/social/feed?limit=20&cursor=...`：按时间倒序返回最近的小程序上新/更新公告与最新成员评论动态。
- `POST /api/v1/social/feed/announce`：小程序作者在发布重要功能或里程碑（如“新版本已发布”）时，可主动向大堂动态流推送一条简短广播 `{ "appSlug": "sample-tool", "summary": "..." }`。

---

## 4. 插件与沙盒

以下路径均以 `/api/v1` 为前缀，沿用成员鉴权、内部代理、请求标识及统一响应信封。除文件流外，成功响应使用 `{ok:true,data}`。只允许受信来源预检，禁止对空源开放 CORS。

| 方法与路径 | 返回 data |
| --- | --- |
| `GET /plugins/registry` | 版本、生成时间、规范化清单摘要和插件元数据，最多 64 项、256 KiB |
| `GET /plugins/{slug}/bundle` | 版本、摘要、字节数、JS 与 CSS，调用方须与清单交叉验证。完整性失败只刷新清单一次 |
| `POST /sandbox/partitions/{targetSlug}` | `targetSlug, partitionKey, generation, pendingDeletes`。重复申请返回稳定绑定 |
| `DELETE /storage/sandbox/{targetSlug}?expectedGeneration=1&opId=<uuid>` | `cleared, targetSlug, partitionKey, generation, deletedFileIds`。只在磁盘确认删除后成功 |

迁移 `0002` 用完整用户 UUID 与完整目标 slug 联合唯一，生成 `sbx-` 后接 32 位小写十六进制的随机键。正式插件名保留 `shell` 和 `sbx-` 前缀。宿主以 `X-Daydream-Caller-Scope` 发送实际分区、正式 slug 或 shell。沙盒还必须带正整数 `X-Daydream-Sandbox-Gen`。未知键、跨区及跨用户访问返回 403，管理员同样受限。请求携带的沙盒代次与分区当前代次不一致时返回 `409 SANDBOX_RESET`，客户端须刷新分区状态并使用新代次重试；清空后的旧代次视图同样不可读写。包读取并发 2、排队 8，超额 429。上传并发 1、排队 2。授权同意与出口审计接口（`/miniapps/{appSlug}/consents` 与 `/miniapps/{appSlug}/egress-audit`）仅适用于正式小程序 slug，并在 `miniapp_consents`、`miniapp_egress_audit` 中按用户与小程序隔离。

按 ID 读删先反查业务行。事务内先对分区加共享锁并验所有人和代次，再锁业务行并复核原有 ACL。清空持分区排他锁。头像只绑定本人 shell 图片，跨区仅读活跃成员当前头像。缓存按会话、实际分区、代次和规范化 URL 隔离，使用前重新授权。沙盒不得收藏或广播。正式根评论与动态联动，Feed 和大堂在分页、聚合前排除沙盒。

清空须带稳定操作 UUID 和与头一致的期望代次。未曾分配的目标用目标 slug 和初始代次请求，返回空键、代次 0、空数组。其余情况锁内按用户、分区、原代次和操作 ID 确认回执。首次清空同事务升代、解绑头像、保存全量文件 ID、登记待删并移除业务行。每分区最多 2,048 个文件。物理删除每批最多 100 个，校验路径并拒绝软链接，已不存在视为成功。失败保留队列，启动及下次访问继续清理。

清空中冻结旧视图，断线后用原参数重试。重复请求返回原回执，不能清除新代数据。仅保留最近 16 个完成回执，未完成项保留。过期重放返回冲突。完成时逐 ID 作废所有作用域的缓存与在途请求，再查询当前分区，防止旧回执倒退代次。
