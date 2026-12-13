# Daydream Hotel 后端接口文档与 PostgreSQL 数据模型规范

- **文档编号**：`DH-SPEC-02`
- **版本**：`v1.0.0`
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

阶段 0 采用邀请码、Argon2id 口令与 WebAuthn Passkey。独立 OIDC 与三种注册策略属于阶段 1 路线。

1. 生产先校验内部代理凭据，错误或缺失返回 403。只有精确 GET /api/v1/health 的无转发头回环探针例外。
2. 生产强制 `cookie_only`。拒绝 Bearer 与混合凭据。会话 `__Host-dh_session` 和仪式关联 `__Host-dh_passkey_challenge` 采用 HttpOnly、Secure、SameSite=Strict、Path=/，不设 Domain。写请求的 Origin 须精确命中可信源。注销销毁数据库会话并清除 Cookie。公开源码元数据与归档见部署手册。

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
| `400` | `VALIDATION_FAILED` | 请求参数、路径变量或 JSON 字段未通过 Zod Schema 校验 |
| `401` | `AUTH_REQUIRED` | 未携带会话凭证、会话已过期或账号已被停用 |
| `403` | `FORBIDDEN_ROLE` | 普通 `member` 尝试调用仅 `admin` 可用的管理接口，或越权修改他人私有记录 |
| `403` | `INVITE_INVALID` | 邀请码不存在、已过期、已被作废或已达最大使用次数 |
| `404` | `RESOURCE_NOT_FOUND` | 目标小程序记录、评论或文件不存在 |
| `409` | `CONFLICT_VERSION` | 通用存储更新时传入的 `expectedVersion` 与数据库当前版本不一致（并发写冲突） |
| `409` | `DUPLICATE_ENTRY` | 用户名已被占用，或同一唯一键重复创建 |
| `413` | `PAYLOAD_TOO_LARGE` | 普通正文 262144 字节，三条存储写正文 327680 字节，业务值 262144 字节，上传另计。网关原生 413 不含应用信封 |
| `429` | `RATE_LIMITED` | `Retry-After` 为至少 1 秒的整数，上传排队已满时为 3 |
| `500` | `INTERNAL_ERROR` | 未预期异常返回通用提示和 `error.details.requestId`。全局异常日志仅输出 `[API_ERROR][requestId=<UUID>]`，不记录异常原文、堆栈、凭证或敏感明文 |
六组独立固定窗口每组最多 4096 个 SHA-256 键。公开认证 IP 每 5 分钟 60 次、同 IP 账号登录 12 次、Passkey 20 次、用户上传 30 次。邀请注册 IP 每 10 分钟 5 次、用户改密 8 次。满表先清过期，仍满拒绝新键，等待不超过 60 秒。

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
    varchar scope "user | app"
    uuid owner_user_id FK "nullable when scope=app"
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
    uuid created_by FK
    uuid updated_by FK
    int version
    timestamptz created_at
    timestamptz updated_at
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

除 `Better Auth` 自动管理的会话与 Passkey 凭证表（`sessions`、`accounts`、`passkeys`）外，平台业务核心表严格按以下约束建表：

```typescript
import {
  pgTable, uuid, varchar, text, integer, boolean, timestamp, jsonb, index, uniqueIndex, primaryKey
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

// 4. 免写后台通用存储 A：键值配置表（个人偏好或小程序全局单例状态）
export const miniappKv = pgTable('miniapp_kv', {
  id: uuid('id').defaultRandom().primaryKey(),
  appSlug: varchar('app_slug', { length: 64 }).notNull(),
  scope: varchar('scope', { length: 16 }).$type<'user' | 'app'>().notNull(),
  ownerUserId: uuid('owner_user_id').references(() => users.id, { onDelete: 'cascade' }),
  key: varchar('key', { length: 128 }).notNull(),
  value: jsonb('value').notNull(),
  version: integer('version').notNull().default(1),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  uniqueIndex('uq_miniapp_kv_slot').on(t.appSlug, t.scope, t.ownerUserId, t.key),
]);

// 5. 免写后台通用存储 B：成员共享结构化集合表（JSONB + GIN 索引）
export const miniappRecords = pgTable('miniapp_records', {
  id: uuid('id').defaultRandom().primaryKey(),
  appSlug: varchar('app_slug', { length: 64 }).notNull(),
  collection: varchar('collection', { length: 64 }).notNull(),
  data: jsonb('data').$type<Record<string, unknown>>().notNull(),
  createdBy: uuid('created_by').notNull().references(() => users.id),
  updatedBy: uuid('updated_by').notNull().references(() => users.id),
  version: integer('version').notNull().default(1),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
}, (t) => [
  index('idx_records_app_col_created').on(t.appSlug, t.collection, t.createdAt),
  index('idx_records_data_gin').using('gin', t.data),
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
> 当 `miniapp_kv.scope = 'app'` 时，`owner_user_id` 为 `NULL`。在 PostgreSQL 15+ 中，迁移脚本对 `uq_miniapp_kv_slot` 唯一索引启用 `UNIQUE NULLS NOT DISTINCT (app_slug, scope, owner_user_id, key)`，确保应用级全局 Key 严格唯一。

---

## 3. 四大底座模块接口规范

### 3.1 模块一：身份认证、Passkey 与成员管理

#### 1) 凭邀请码注册账号
- **路径**：`POST /api/v1/auth/register-with-invite`（公开白名单，含 IP 限流 `5 次/10 分钟`）
- **请求体**：
  ```json
  {
    "inviteCode": "DH-TEST-INVITE",
    "username": "member_alpha",
    "displayName": "成员甲",
    "password": "correct-horse-battery-staple"
  }
  ```
- 注册、改密与生产引导统一先检查 8 至 128 个 UTF-16 码元和 512 UTF-8 字节，再以离线 zxcvbn 得分至少 3 判定。核心与 common 为 3.0.4，en 为 3.0.2，覆盖常见泄露口令、英文、键盘、重复、序列、日期、L33t 和账号昵称及应用名。注册预检后才哈希，事务内复核并原子核销。改密拒绝新旧相同。登录保留存量弱哈希兼容。

#### 2) 账号密码登录 / 退出 / 当前会话查询
- `POST /api/v1/auth/login` 用户名 trim 后 1 至 128 码元，登录或当前密码 1 至 1024 码元。成功返回成员信息并设置会话 Cookie。
- `POST /api/v1/auth/logout` 销毁服务端会话。失败时客户端也清除本地状态并提示。
- `GET /api/v1/auth/me`：返回当前登录成员详情及已绑定的 Passkey 设备列表。

#### 3) WebAuthn Passkey 免密指纹 / 面容登录与绑定
由 `Better Auth` Passkey 插件提供标准端点：
- `GET|POST /api/v1/auth/passkey/generate-register-options` 需登录。公开 challenge 交给 WebAuthn API，关联状态由 HttpOnly Cookie 传递。完成验证或注销时清除关联 Cookie。
- `POST /api/v1/auth/passkey/verify-registration`（完成设备公钥登记）
- `GET|POST /api/v1/auth/passkey/generate-authenticate-options` 支持 query 或 JSON 中最多 128 码元的 username。`POST /api/v1/auth/passkey/verify-authentication` 完成登录。

#### 4) 成员名录与个人资料（供小程序选人组件直接复用，如分组选取参与者）
- `GET /api/v1/members`（需登录）：返回全部活跃成员简表 `[{ "id", "username", "displayName", "avatarUrl", "role" }]`。
- `PATCH /api/v1/members/me`（需登录）：修改本人 `displayName`、`avatarFileId` 或密码。

#### 5) 邀请码管理（仅 `admin` 可调用）
- `POST /api/v1/invites`：传入 `{ "maxUses": 4, "expiresInHours": 72, "note": "新成员" }`，生成邀请码。
- `GET /api/v1/invites`：查看邀请码列表及核销状态。
- `DELETE /api/v1/invites/:id`：立即作废指定邀请码。

---

### 3.2 模块二：小程序目录与免写后台通用 JSONB 存储

#### 1) 大堂个人常用收藏同步
小程序清单由发布工具独立生成，宿主使用鉴权接口读取。收藏排序与互动摘要仅聚合正式数据。
- `GET /api/v1/miniapps/lobby-meta`：一次性返回当前用户的收藏 `appSlug[]` 列表，以及各小程序的评论总数与 4 类 SVG 表态聚合计数（避免大堂渲染 N+1 请求）。
- `POST /api/v1/miniapps/:appSlug/favorite`：切换收藏状态 `{ "pinned": true }`。

#### 2) 通用键值存储（KV API — 适合个人偏好、草稿、游戏最高分或小程序全局开关）
- **读取键值**：`GET /api/v1/storage/:appSlug/kv/:key?scope=user|app`
  - `scope=user`（默认）：仅读取当前登录成员本人在该小程序下的私有键值；
  - `scope=app`：读取该小程序所有成员共享的全局配置键值。
  - 若键尚不存在，返回 `200` 及 `{ "ok": true, "data": { "value": null, "version": 0 } }`（避免前端首次读取满屏 `404` 报错）。
- **写入键值**：`PUT /api/v1/storage/:appSlug/kv/:key`
  - 与下述集合 POST 和 PATCH 均允许 320 KiB 传输正文。业务值、规范化 data、合并结果分别按紧凑 JSON 的 UTF-8 长度限制 256 KiB。传输超限 details.layer 为 transport，业务超限包含 sizeBytes。
  ```json
  {
    "scope": "user",
    "value": { "spicyLevel": "mild", "excludeCoriander": true },
    "expectedVersion": 1
  }
  ```
  - 传入 `expectedVersion` 时执行 CAS 乐观锁更新；省略时执行直接覆盖写入，成功返回新 `version`。
- **删除键值**：`DELETE /api/v1/storage/:appSlug/kv/:key?scope=user|app`

#### 3) 通用结构化共享集合（Collections API — 适合餐厅池、AA 账单、投票项、灵感卡片等列表数据）
- **查询集合列表**：`GET /api/v1/storage/:appSlug/collections/:collection`
  - **查询参数**：
    - `limit`：默认 `50`，最大 `200`
    - `cursor`：游标分页令牌
    - `order`：`'desc'`（默认，按创建时间倒序）或 `'asc'`
    - `filter`：URL 编码的 JSON 对象，后端转化为 PostgreSQL 参数化 `data @> $filter::jsonb` 查询（命中 `GIN` 索引，严禁拼接原始 SQL 字符串！）。例如筛选分类为火锅的餐厅：`?filter={"category":"hotpot"}`
    - `mineOnly`：`true` 时仅筛选 `created_by = 当前用户` 的记录。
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
          "createdBy": { "id": "...", "displayName": "成员甲", "avatarUrl": null },
          "version": 1,
          "createdAt": "2026-12-11T12:00:00.000Z",
          "updatedAt": "2026-12-11T12:00:00.000Z"
        }
      ],
      "meta": { "nextCursor": null, "hasMore": false }
    }
    ```
- **新增集合记录**：`POST /api/v1/storage/:appSlug/collections/:collection`
  - **请求体**：`{ "data": { "name": "街角炭火烧鸟", "weight": 1 } }`（单条 `data` 限制 `<= 256 KiB`）。
- **局部合并更新记录**：`PATCH /api/v1/storage/:appSlug/collections/:collection/:recordId`
  - **请求体**：
    ```json
    {
      "patch": { "weight": 3 },
      "mode": "shallow_merge",
      "expectedVersion": 1
    }
    ```
  - **更新模式**：
    - `shallow_merge`（默认）：使用 PostgreSQL `miniapp_records.data || $patch::jsonb` 原子合并顶层字段，无需重传整份大对象；
    - `replace`：完整替换 `data` 字段。
  - **权限规则**：默认所有活跃 `member` 均可修改共享集合记录（每次修改自动记录 `updated_by`）；若某集合需限制“仅创建者本人可改”，可在创建时于 `data._acl` 标记 `"owner_only"` 或调用专用扩展接口。
- **删除集合记录**：`DELETE /api/v1/storage/:appSlug/collections/:collection/:recordId`（创建者本人或 `admin` 可删）。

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

迁移 `0002` 用完整用户 UUID 与完整目标 slug 联合唯一，生成 `sbx-` 后接 32 位小写十六进制的随机键。正式插件名保留 `shell` 和 `sbx-` 前缀。宿主以 `X-Daydream-Caller-Scope` 发送实际分区、正式 slug 或 shell。沙盒还必须带正整数 `X-Daydream-Sandbox-Gen`。未知键、跨区及跨用户访问返回 403，管理员同样受限。陈旧写入返回 409，包读取并发 2、排队 8，超额 429。上传并发 1、排队 2。

按 ID 读删先反查业务行。事务内先对分区加共享锁并验所有人和代次，再锁业务行并复核原有 ACL。清空持分区排他锁。头像只绑定本人 shell 图片，跨区仅读活跃成员当前头像。缓存按会话、实际分区、代次和规范化 URL 隔离，使用前重新授权。沙盒不得收藏或广播。正式根评论与动态联动，Feed 和大堂在分页、聚合前排除沙盒。

清空须带稳定操作 UUID 和与头一致的期望代次。未曾分配的目标用目标 slug 和初始代次请求，返回空键、代次 0、空数组。其余情况锁内按用户、分区、原代次和操作 ID 确认回执。首次清空同事务升代、解绑头像、保存全量文件 ID、登记待删并移除业务行。每分区最多 2,048 个文件。物理删除每批最多 100 个，校验路径并拒绝软链接，已不存在视为成功。失败保留队列，启动及下次访问继续清理。

清空中冻结旧视图，断线后用原参数重试。重复请求返回原回执，不能清除新代数据。仅保留最近 16 个完成回执，未完成项保留。过期重放返回冲突。完成时逐 ID 作废所有作用域的缓存与在途请求，再查询当前分区，防止旧回执倒退代次。
