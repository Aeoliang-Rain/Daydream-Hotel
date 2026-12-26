import { createHash } from "node:crypto";
import {
  AppSlugSchema,
  type CollectionAccessPolicy,
  CollectionBatchRequestSchema,
  CollectionCreateRequestSchema,
  CollectionNameSchema,
  CollectionPatchRequestSchema,
  CollectionQuerySchema,
  type CollectionRecordDto,
  CollectionRecordDtoSchema,
  FavoriteToggleRequestSchema,
  KvKeySchema,
  KvListItemSchema,
  KvListQuerySchema,
  KvPutRequestSchema,
  type KvScope,
  KvScopeSchema,
  KvValueDtoSchema,
  LobbyMetaDtoSchema,
  apiPaginatedSuccessSchema,
  apiSuccessSchema,
  canonicalPolicyJcs,
} from "@daydream/contracts";
import { createRoute, z } from "@hono/zod-openapi";
import { type SQL, and, asc, count, desc, eq, gt, inArray, isNull, ne, or, sql } from "drizzle-orm";
import { deploymentLimits } from "../../config.js";
import type { AppDatabase } from "../../db/index.js";
import * as schema from "../../db/schema/index.js";
import { AppException, assertJsonbSize, ok, okPaginated } from "../../lib/http.js";
import { createOpenApiRouter, openApiErrorResponses } from "../../lib/openapi.js";
import { createRawResponse } from "../../lib/response.js";
import { assertRegisteredAppSlug, formal, scoped, verifyScopeOnce } from "../../lib/scope.js";
import { requireAuthUser } from "../../middlewares/auth-guard.js";
import {
  type CollectionEventPayload,
  type CollectionEventSubscription,
  publishCollectionEvent,
  subscribeCollectionEvents,
} from "./events.js";

type Policy = ReturnType<typeof deploymentLimits>;
function queryLimits(c: { req: { query: (key: string) => string | undefined } }, policy: Policy) {
  const clamp = (
    key: "maxFilterBytes" | "maxFilterKeys" | "maxFilterInItems" | "maxCursorLength",
  ) => collectionCeiling(policy[key], c.req.query(key));
  return {
    ...policy,
    maxFilterBytes: clamp("maxFilterBytes"),
    maxFilterKeys: clamp("maxFilterKeys"),
    maxFilterInItems: clamp("maxFilterInItems"),
    maxCursorLength: clamp("maxCursorLength"),
  };
}
const FILTER_PATH_SEGMENT = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const DATA_ORDER_BY_PATTERN =
  /^data\.[A-Za-z_][A-Za-z0-9_]{0,63}(?:\.[A-Za-z_][A-Za-z0-9_]{0,63}){0,2}$/;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PG_MICRO_ISO_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/;
const NUMERIC_VALUE_PATTERN = /^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/;

type UserIdentity = { id: string; role: "admin" | "member" };
type RecordRow = typeof schema.miniappRecords.$inferSelect;
type AuthorBadge = { id: string; displayName: string; avatarUrl: string | null };
type AuthorMap = Map<string, AuthorBadge>;

interface CollectionCursorV2 {
  v: 2;
  orderBy: string;
  sortType: "string" | "number";
  order: "asc" | "desc";
  val: unknown;
  isNull: boolean;
  id: string;
}

interface BatchCreateResult {
  op: "create";
  record: RecordRow;
  created: boolean;
}

interface BatchUpdateResult {
  op: "update";
  record: RecordRow;
}

interface BatchDeleteResult {
  op: "delete";
  id: string;
  deleted: true;
}

type BatchOperationResult = BatchCreateResult | BatchUpdateResult | BatchDeleteResult;

const CollectionCountQuerySchema = CollectionQuerySchema.pick({
  filter: true,
  mineOnly: true,
});

const CollectionChangesQuerySchema = z.object({
  since: z.string().datetime({ offset: true }),
  limit: z.coerce.number().int().min(1).max(100).default(50),
});

const CollectionChangeItemSchema = z.object({
  recordId: z.string().uuid(),
  version: z.number().int().min(1),
  updatedAt: z.string().datetime(),
});

const CollectionChangesResponseSchema = z.object({
  ok: z.literal(true),
  data: z.array(CollectionChangeItemSchema),
  meta: z.object({ serverTime: z.string().datetime() }),
});

const BatchResultItemSchema = z.object({
  op: z.enum(["create", "update", "delete"]),
  record: CollectionRecordDtoSchema.optional(),
  created: z.boolean().optional(),
  id: z.string().uuid().optional(),
  deleted: z.literal(true).optional(),
});

const BatchResponseSchema = apiSuccessSchema(z.object({ results: z.array(BatchResultItemSchema) }));

function avatarUrlFromFileId(fileId: string | null | undefined): string | null {
  return fileId ? `/api/v1/files/${fileId}` : null;
}

function notFoundRecord(): never {
  throw new AppException("RESOURCE_NOT_FOUND", "目标集合记录不存在");
}

function validationError(message: string): never {
  throw new AppException("VALIDATION_FAILED", message);
}

function canReadRecord(user: UserIdentity, record: RecordRow): boolean {
  return user.role === "admin" || record.accessPolicy !== "private" || record.createdBy === user.id;
}

function readAclCondition(user: UserIdentity): SQL | undefined {
  if (user.role === "admin") return undefined;
  return or(
    ne(schema.miniappRecords.accessPolicy, "private"),
    eq(schema.miniappRecords.createdBy, user.id),
  )!;
}

function assertPatchAllowed(user: UserIdentity, record: RecordRow, accessProvided: boolean): void {
  const manager = user.role === "admin" || record.createdBy === user.id;
  if (record.accessPolicy === "private") {
    if (!manager) notFoundRecord();
    return;
  }
  if (record.accessPolicy === "members_read") {
    if (!manager) throw new AppException("FORBIDDEN_ROLE", "当前成员无权修改该集合记录");
    return;
  }
  if (accessProvided && !manager) {
    throw new AppException("FORBIDDEN_ROLE", "仅记录创建者或平台管理员可变更访问策略");
  }
}

function assertDeleteAllowed(user: UserIdentity, record: RecordRow): void {
  const manager = user.role === "admin" || record.createdBy === user.id;
  if (record.accessPolicy === "private") {
    if (!manager) notFoundRecord();
    return;
  }
  if (!manager) {
    throw new AppException("FORBIDDEN_ROLE", "仅记录创建者或平台管理员可删除该记录");
  }
}

function mergeRecordData(
  existing: Record<string, unknown>,
  patch: Record<string, unknown> | undefined,
  mode: "shallow_merge" | "replace",
): Record<string, unknown> {
  if (patch === undefined) return existing;
  return mode === "replace" ? patch : { ...existing, ...patch };
}

function computeRecordHash(data: Record<string, unknown>, access: CollectionAccessPolicy): string {
  try {
    return createHash("sha256").update(canonicalPolicyJcs({ data, access }), "utf8").digest("hex");
  } catch {
    throw new AppException("VALIDATION_FAILED", "记录内容包含不支持的数值或字符");
  }
}

async function loadAuthorMap(db: AppDatabase, userIds: Iterable<string>): Promise<AuthorMap> {
  const uniqueIds = Array.from(new Set(userIds));
  const map: AuthorMap = new Map();
  if (uniqueIds.length === 0) return map;
  const authors = await db
    .select({
      id: schema.users.id,
      displayName: schema.users.displayName,
      validAvatarId: schema.files.id,
    })
    .from(schema.users)
    .leftJoin(schema.files, eq(schema.users.avatarFileId, schema.files.id))
    .where(inArray(schema.users.id, uniqueIds));
  for (const author of authors) {
    map.set(author.id, {
      id: author.id,
      displayName: author.displayName,
      avatarUrl: avatarUrlFromFileId(author.validAvatarId),
    });
  }
  return map;
}

function toRecordDto(record: RecordRow, authors: AuthorMap): CollectionRecordDto {
  const creator = authors.get(record.createdBy) ?? {
    id: record.createdBy,
    displayName: "未知成员",
    avatarUrl: null,
  };
  const updater = authors.get(record.updatedBy) ?? creator;
  return {
    id: record.id,
    appSlug: record.appSlug,
    collection: record.collection,
    data: record.data,
    accessPolicy: record.accessPolicy,
    createdBy: creator,
    updatedBy: updater,
    version: record.version,
    createdAt: record.createdAt.toISOString(),
    updatedAt: record.updatedAt.toISOString(),
  };
}

function kvSlotCondition(appSlug: string, scope: KvScope, ownerUserId: string | null, key: string) {
  return and(
    eq(schema.miniappKv.appSlug, appSlug),
    eq(schema.miniappKv.scope, scope),
    ownerUserId === null
      ? isNull(schema.miniappKv.ownerUserId)
      : eq(schema.miniappKv.ownerUserId, ownerUserId),
    eq(schema.miniappKv.key, key),
  )!;
}

function collectionCeiling(max: number, requested?: string) {
  return requested && /^[1-9]\d{0,6}$/.test(requested) ? Math.min(max, Number(requested)) : max;
}
async function lockCollection(tx: AppDatabase, slug: string, collection: string) {
  await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${slug}),hashtext(${collection}))`);
}
async function assertCollectionQuota(
  quota: number,
  tx: AppDatabase,
  appSlug: string,
  collection: string,
): Promise<void> {
  const [row] = await tx
    .select({ n: count() })
    .from(schema.miniappRecords)
    .where(
      and(
        eq(schema.miniappRecords.appSlug, appSlug),
        eq(schema.miniappRecords.collection, collection),
      ),
    );
  if (Number(row?.n ?? 0) >= quota) {
    throw new AppException("RECORD_QUOTA_EXCEEDED", `集合记录数量已达 ${quota} 条上限`);
  }
}

interface InsertRecordParams {
  appSlug: string;
  collection: string;
  data: Record<string, unknown>;
  access: CollectionAccessPolicy;
  userId: string;
  idempotencyKey?: string;
  beforeInsert?: () => unknown;
}

async function insertRecordOnce(
  tx: AppDatabase,
  params: InsertRecordParams,
): Promise<{ record: RecordRow; created: boolean }> {
  const idempotencyHash = params.idempotencyKey
    ? computeRecordHash(params.data, params.access)
    : null;
  if (params.idempotencyKey && idempotencyHash) {
    const [existing] = await tx
      .select()
      .from(schema.miniappRecords)
      .where(
        and(
          eq(schema.miniappRecords.appSlug, params.appSlug),
          eq(schema.miniappRecords.collection, params.collection),
          eq(schema.miniappRecords.createdBy, params.userId),
          eq(schema.miniappRecords.idempotencyKey, params.idempotencyKey),
        ),
      )
      .limit(1);
    if (existing) {
      if (existing.idempotencyHash !== idempotencyHash) {
        throw new AppException("IDEMPOTENCY_CONFLICT", "幂等键已被用于不同的记录内容");
      }
      return { record: existing, created: false };
    }
  }
  if (params.beforeInsert) await params.beforeInsert();
  const values = {
    appSlug: params.appSlug,
    collection: params.collection,
    data: params.data,
    accessPolicy: params.access,
    createdBy: params.userId,
    updatedBy: params.userId,
    version: 1,
    idempotencyKey: params.idempotencyKey ?? null,
    idempotencyHash,
  };
  if (!params.idempotencyKey) {
    const [created] = await tx.insert(schema.miniappRecords).values(values).returning();
    if (!created) throw new AppException("INTERNAL_ERROR", "创建集合记录失败");
    return { record: created, created: true };
  }
  const inserted = await tx
    .insert(schema.miniappRecords)
    .values(values)
    .onConflictDoNothing({
      target: [
        schema.miniappRecords.appSlug,
        schema.miniappRecords.collection,
        schema.miniappRecords.createdBy,
        schema.miniappRecords.idempotencyKey,
      ],
      where: sql`"idempotency_key" IS NOT NULL`,
    })
    .returning();
  const created = inserted[0];
  if (created) return { record: created, created: true };
  const [existing] = await tx
    .select()
    .from(schema.miniappRecords)
    .where(
      and(
        eq(schema.miniappRecords.appSlug, params.appSlug),
        eq(schema.miniappRecords.collection, params.collection),
        eq(schema.miniappRecords.createdBy, params.userId),
        eq(schema.miniappRecords.idempotencyKey, params.idempotencyKey),
      ),
    )
    .limit(1);
  if (!existing) throw new AppException("INTERNAL_ERROR", "幂等记录写入未完成");
  if (existing.idempotencyHash !== idempotencyHash) {
    throw new AppException("IDEMPOTENCY_CONFLICT", "幂等键已被用于不同的记录内容");
  }
  return { record: existing, created: false };
}

function parseFilterPath(path: string): string[] {
  const segments = path.split(".");
  if (segments.length === 0 || segments.length > 3) {
    validationError("filter 字段路径最多支持 3 层");
  }
  for (const segment of segments) {
    if (!FILTER_PATH_SEGMENT.test(segment)) validationError("filter 字段路径格式非法");
  }
  return segments;
}

function pathParamsSql(segments: readonly string[]): SQL {
  return sql.join(
    segments.map((segment) => sql`${segment}`),
    sql`, `,
  );
}

function extractPathSql(segments: readonly string[]): SQL {
  return sql`jsonb_extract_path(${schema.miniappRecords.data}, ${pathParamsSql(segments)})`;
}

function extractPathTextSql(segments: readonly string[]): SQL {
  return sql`jsonb_extract_path_text(${schema.miniappRecords.data}, ${pathParamsSql(segments)})`;
}

function jsonbParam(value: unknown): SQL {
  const serialized = JSON.stringify(value);
  if (serialized === undefined) validationError("filter 条件值无效");
  return sql`${serialized}::jsonb`;
}

function compareSql(left: SQL, right: SQL, op: "$gt" | "$gte" | "$lt" | "$lte"): SQL {
  if (op === "$gt") return sql`${left} > ${right}`;
  if (op === "$gte") return sql`${left} >= ${right}`;
  if (op === "$lt") return sql`${left} < ${right}`;
  return sql`${left} <= ${right}`;
}

function compileComparison(
  segments: readonly string[],
  op: "$gt" | "$gte" | "$lt" | "$lte",
  operand: unknown,
): SQL {
  const extracted = extractPathSql(segments);
  const extractedText = extractPathTextSql(segments);
  if (typeof operand === "number") {
    if (!Number.isFinite(operand)) validationError("数值比较操作数必须为有限数值");
    const numericOperand = String(Object.is(operand, -0) ? 0 : operand);
    const projection = sql`CASE WHEN jsonb_typeof(${extracted}) = 'number' THEN (${extractedText})::numeric END`;
    return compareSql(projection, sql`${numericOperand}::numeric`, op);
  }
  if (typeof operand === "string") {
    const condition = compareSql(extractedText, sql`${operand}`, op);
    return sql`(jsonb_typeof(${extracted}) = 'string' AND ${condition})`;
  }
  return validationError("比较操作数仅支持数值或字符串");
}

function compileFilterField(limits: Policy, path: string, raw: unknown): SQL[] {
  const segments = parseFilterPath(path);
  const extracted = extractPathSql(segments);
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return [sql`${extracted} = ${jsonbParam(raw)}`];
  }
  const keys = Object.keys(raw);
  const hasOperator = keys.some((key) => key.startsWith("$"));
  if (!hasOperator) return [sql`${extracted} = ${jsonbParam(raw)}`];
  if (keys.some((key) => !key.startsWith("$"))) {
    validationError("filter 操作符条件格式非法");
  }
  const operatorObject = raw as Record<string, unknown>;
  const compiled: SQL[] = [];
  for (const key of keys) {
    const operand = operatorObject[key];
    if (key === "$eq") {
      compiled.push(sql`${extracted} = ${jsonbParam(operand)}`);
    } else if (key === "$ne") {
      compiled.push(sql`${extracted} <> ${jsonbParam(operand)}`);
    } else if (key === "$in") {
      if (!Array.isArray(operand)) validationError("$in 操作数必须为数组");
      if (operand.length > limits.maxFilterInItems)
        validationError(`$in 操作数最多支持 ${limits.maxFilterInItems} 项`);
      if (operand.length === 0) {
        compiled.push(sql`false`);
      } else {
        const list = sql.join(
          operand.map((item) => jsonbParam(item)),
          sql`, `,
        );
        compiled.push(sql`${extracted} IN (${list})`);
      }
    } else if (key === "$gt" || key === "$gte" || key === "$lt" || key === "$lte") {
      compiled.push(compileComparison(segments, key, operand));
    } else if (key === "$exists") {
      if (typeof operand !== "boolean") validationError("$exists 操作数必须为布尔值");
      compiled.push(operand ? sql`${extracted} IS NOT NULL` : sql`${extracted} IS NULL`);
    } else {
      validationError("不支持的 filter 操作符");
    }
  }
  return compiled;
}

function compileFilter(limits: Policy, rawFilter: string | undefined): SQL[] {
  if (rawFilter === undefined) return [];
  if (Buffer.byteLength(rawFilter, "utf8") > limits.maxFilterBytes) {
    validationError(`filter 超出 ${limits.maxFilterBytes} 字节上限`);
  }
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(rawFilter);
  } catch {
    validationError("filter 参数必须是合法的 JSON 对象");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    validationError("filter 参数必须是 JSON 键值对象");
  }
  const entries = Object.entries(parsed as Record<string, unknown>);
  if (entries.length > limits.maxFilterKeys)
    validationError(`filter 条件数量最多 ${limits.maxFilterKeys} 个`);
  const conditions: SQL[] = [];
  for (const [path, value] of entries) {
    conditions.push(...compileFilterField(limits, path, value));
  }
  return conditions;
}

function parseDataOrderBy(orderBy: string): string[] | null {
  if (orderBy === "createdAt" || orderBy === "updatedAt") return null;
  if (!DATA_ORDER_BY_PATTERN.test(orderBy)) validationError("orderBy 字段格式非法");
  const segments = orderBy.slice("data.".length).split(".");
  for (const segment of segments) {
    if (!FILTER_PATH_SEGMENT.test(segment)) validationError("orderBy 字段格式非法");
  }
  return segments;
}

function buildSortProjection(segments: readonly string[], sortType: "string" | "number"): SQL {
  const extracted = extractPathSql(segments);
  const extractedText = extractPathTextSql(segments);
  if (sortType === "number") {
    return sql`CASE WHEN jsonb_typeof(${extracted}) = 'number' THEN (${extractedText})::numeric END`;
  }
  return sql`CASE WHEN jsonb_typeof(${extracted}) = 'string' THEN ${extractedText} END`;
}

function encodeCollectionCursor(limits: Policy, cursor: CollectionCursorV2): string {
  const encoded = Buffer.from(JSON.stringify(cursor), "utf8").toString("base64url");
  if (encoded.length > limits.maxCursorLength) {
    throw new AppException("PAYLOAD_TOO_LARGE", "分页游标超出长度上限");
  }
  return encoded;
}

function decodeCollectionCursor(
  limits: Policy,
  raw: string,
  expected: { orderBy: string; sortType: "string" | "number"; order: "asc" | "desc" },
): CollectionCursorV2 {
  if (raw.length === 0 || raw.length > limits.maxCursorLength || !/^[A-Za-z0-9_-]+$/.test(raw)) {
    validationError("分页游标格式无效");
  }
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(Buffer.from(raw, "base64url").toString("utf8"));
  } catch {
    validationError("分页游标格式无效");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    validationError("分页游标格式无效");
  }
  const cursorObject = parsed as Record<string, unknown>;
  if (cursorObject.v !== 2) validationError("分页游标版本无效");
  const orderBy = cursorObject.orderBy;
  const sortType = cursorObject.sortType;
  const order = cursorObject.order;
  const id = cursorObject.id;
  const isNull = cursorObject.isNull;
  if (typeof orderBy !== "string" || typeof sortType !== "string" || typeof order !== "string") {
    validationError("分页游标字段无效");
  }
  if (typeof id !== "string" || !UUID_PATTERN.test(id) || typeof isNull !== "boolean") {
    validationError("分页游标字段无效");
  }
  if (orderBy !== expected.orderBy || sortType !== expected.sortType || order !== expected.order) {
    validationError("分页游标与当前查询排序不一致");
  }
  if (orderBy === "createdAt" || orderBy === "updatedAt") {
    const val = cursorObject.val;
    if (
      isNull ||
      typeof val !== "string" ||
      !PG_MICRO_ISO_PATTERN.test(val) ||
      Number.isNaN(Date.parse(val))
    ) {
      validationError("分页游标排序值无效");
    }
    return {
      v: 2,
      orderBy,
      sortType: expected.sortType,
      order: expected.order,
      val,
      isNull: false,
      id,
    };
  }
  if (!DATA_ORDER_BY_PATTERN.test(orderBy)) validationError("分页游标排序字段无效");
  if (isNull) {
    if (cursorObject.val !== null) validationError("分页游标排序值无效");
    return {
      v: 2,
      orderBy,
      sortType: expected.sortType,
      order: expected.order,
      val: null,
      isNull: true,
      id,
    };
  }
  const val = cursorObject.val;
  if (expected.sortType === "number") {
    const validNumber =
      (typeof val === "number" && Number.isFinite(val)) ||
      (typeof val === "string" && NUMERIC_VALUE_PATTERN.test(val));
    if (!validNumber) validationError("分页游标排序值无效");
  } else if (typeof val !== "string") {
    validationError("分页游标排序值无效");
  }
  return {
    v: 2,
    orderBy,
    sortType: expected.sortType,
    order: expected.order,
    val,
    isNull: false,
    id,
  };
}

function buildCursorPredicate(
  cursor: CollectionCursorV2,
  options: {
    orderBy: string;
    sortType: "string" | "number";
    order: "asc" | "desc";
    projection: SQL | null;
  },
): SQL {
  const idComparison = options.order === "desc" ? sql`<` : sql`>`;
  if (options.orderBy === "createdAt" || options.orderBy === "updatedAt") {
    const column =
      options.orderBy === "createdAt"
        ? schema.miniappRecords.createdAt
        : schema.miniappRecords.updatedAt;
    const value = cursor.val as string;
    const comparison = options.order === "desc" ? sql`<` : sql`>`;
    return or(
      sql`${column} ${comparison} ${value}::timestamptz`,
      and(
        sql`${column} = ${value}::timestamptz`,
        sql`${schema.miniappRecords.id} ${idComparison} ${cursor.id}::uuid`,
      ),
    )!;
  }
  const projection = options.projection;
  if (!projection) validationError("排序投影缺失");
  if (cursor.isNull) {
    return and(
      sql`${projection} IS NULL`,
      sql`${schema.miniappRecords.id} ${idComparison} ${cursor.id}::uuid`,
    )!;
  }
  const comparison = options.order === "desc" ? sql`<` : sql`>`;
  const valueSql =
    options.sortType === "number"
      ? sql`${String(cursor.val)}::numeric`
      : sql`${String(cursor.val)}`;
  const after = sql`${projection} ${comparison} ${valueSql}`;
  const equality = sql`${projection} = ${valueSql}`;
  return or(
    sql`${projection} IS NULL`,
    after,
    and(equality, sql`${schema.miniappRecords.id} ${idComparison} ${cursor.id}::uuid`),
  )!;
}

export function createMiniAppsModule() {
  const router = createOpenApiRouter();

  router.get("/miniapps/limits", (c) => {
    requireAuthUser(c);
    c.header("Cache-Control", "private, no-store");
    return ok(c, deploymentLimits(c.get("config")));
  });
  // 1. 大堂个人常用收藏
  router.openapi(
    createRoute({
      method: "get",
      path: "/miniapps/lobby-meta",
      tags: ["MiniApps & JSONB Storage"],
      summary: "获取当前成员收藏排序",
      responses: {
        200: {
          description: "大堂聚合元数据",
          content: {
            "application/json": { schema: apiSuccessSchema(LobbyMetaDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const db = c.get("db");

      const favRows = await db
        .select({ appSlug: schema.miniappFavorites.appSlug })
        .from(schema.miniappFavorites)
        .where(
          and(
            eq(schema.miniappFavorites.userId, user.id),
            sql`${schema.miniappFavorites.appSlug} not like 'sbx-%'`,
          ),
        )
        .orderBy(
          asc(schema.miniappFavorites.sortOrder),
          asc(schema.miniappFavorites.createdAt),
          asc(schema.miniappFavorites.appSlug),
        );

      return ok(c, {
        favorites: favRows.map((f) => f.appSlug),
        apps: {},
      });
    },
  );

  // 2. 切换常用收藏状态
  router.openapi(
    createRoute({
      method: "post",
      path: "/miniapps/{appSlug}/favorite",
      tags: ["MiniApps & JSONB Storage"],
      summary: "切换当前成员对指定小程序的常用收藏状态",
      request: {
        params: z.object({ appSlug: AppSlugSchema }),
        body: {
          required: true,
          content: {
            "application/json": { schema: FavoriteToggleRequestSchema },
          },
        },
      },
      responses: {
        200: {
          description: "切换后的收藏状态",
          content: {
            "application/json": {
              schema: apiSuccessSchema(
                z.object({
                  appSlug: z.string(),
                  pinned: z.boolean(),
                }),
              ),
            },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const db = c.get("db");
      const { appSlug } = c.req.valid("param");
      formal(c, appSlug);
      await assertRegisteredAppSlug(c, db, appSlug, { allowShell: false });

      const { pinned, sortOrder } = c.req.valid("json");

      if (pinned) {
        let nextOrder = sortOrder;
        if (nextOrder === undefined) {
          const [maxRow] = await db
            .select({
              maxSort: sql<number>`coalesce(max(${schema.miniappFavorites.sortOrder}), -1)`,
            })
            .from(schema.miniappFavorites)
            .where(
              and(
                eq(schema.miniappFavorites.userId, user.id),
                sql`${schema.miniappFavorites.appSlug} not like 'sbx-%'`,
              ),
            );
          nextOrder = Number(maxRow?.maxSort ?? -1) + 1;
        }
        await db
          .insert(schema.miniappFavorites)
          .values({
            userId: user.id,
            appSlug,
            sortOrder: nextOrder,
          })
          .onConflictDoUpdate({
            target: [schema.miniappFavorites.userId, schema.miniappFavorites.appSlug],
            set: { sortOrder: nextOrder },
          });
      } else {
        await db
          .delete(schema.miniappFavorites)
          .where(
            and(
              eq(schema.miniappFavorites.userId, user.id),
              eq(schema.miniappFavorites.appSlug, appSlug),
            ),
          );
      }

      return ok(c, { appSlug, pinned });
    },
  );

  // 3. 键值存储键列表（keyset cursor on key）
  router.openapi(
    createRoute({
      method: "get",
      path: "/storage/{appSlug}/kv",
      tags: ["MiniApps & JSONB Storage"],
      summary: "列出小程序键值存储中的键与版本信息",
      request: {
        params: z.object({ appSlug: AppSlugSchema }),
        query: KvListQuerySchema,
      },
      responses: {
        200: {
          description: "键列表分页结果",
          content: {
            "application/json": {
              schema: apiPaginatedSuccessSchema(KvListItemSchema),
            },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug } = c.req.valid("param");
      return scoped(c, appSlug, async (db) => {
        const query = c.req.valid("query");
        const ownerUserId = query.scope === "user" ? user.id : null;
        const conditions: SQL[] = [
          eq(schema.miniappKv.appSlug, appSlug),
          eq(schema.miniappKv.scope, query.scope),
          ownerUserId === null
            ? isNull(schema.miniappKv.ownerUserId)
            : eq(schema.miniappKv.ownerUserId, ownerUserId),
        ];
        if (query.prefix !== undefined && query.prefix.length > 0) {
          const escapedPrefix = query.prefix.replace(/[!%_]/g, (char) => `!${char}`);
          conditions.push(sql`${schema.miniappKv.key} LIKE ${`${escapedPrefix}%`} ESCAPE '!'`);
        }
        if (query.cursor !== undefined) {
          const parsedCursor = KvKeySchema.safeParse(query.cursor);
          if (!parsedCursor.success) {
            throw new AppException("VALIDATION_FAILED", "分页游标格式无效");
          }
          conditions.push(gt(schema.miniappKv.key, parsedCursor.data));
        }
        const fetched = await db
          .select({
            key: schema.miniappKv.key,
            version: schema.miniappKv.version,
            updatedAt: schema.miniappKv.updatedAt,
          })
          .from(schema.miniappKv)
          .where(and(...conditions))
          .orderBy(asc(schema.miniappKv.key))
          .limit(query.limit + 1);
        const hasMore = fetched.length > query.limit;
        const rows = hasMore ? fetched.slice(0, query.limit) : fetched;
        const lastRow = rows[rows.length - 1];
        const nextCursor = hasMore && lastRow ? lastRow.key : null;
        return okPaginated(
          c,
          rows.map((row) => ({
            key: row.key,
            version: row.version,
            updatedAt: row.updatedAt.toISOString(),
          })),
          { nextCursor, hasMore },
        );
      });
    },
  );

  // 4. 读取通用键值存储（KV GET）
  router.openapi(
    createRoute({
      method: "get",
      path: "/storage/{appSlug}/kv/{key}",
      tags: ["MiniApps & JSONB Storage"],
      summary: "读取小程序个人偏好、成员共享或应用全局单例键值（不存在时返回 version: 0）",
      request: {
        params: z.object({
          appSlug: AppSlugSchema,
          key: KvKeySchema,
        }),
        query: z.object({
          scope: KvScopeSchema.default("user"),
        }),
      },
      responses: {
        200: {
          description: "键值与当前版本号",
          content: {
            "application/json": { schema: apiSuccessSchema(KvValueDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug, key } = c.req.valid("param");
      return scoped(c, appSlug, async (db) => {
        const { scope } = c.req.valid("query");
        const ownerUserId = scope === "user" ? user.id : null;
        const [row] = await db
          .select()
          .from(schema.miniappKv)
          .where(kvSlotCondition(appSlug, scope, ownerUserId, key))
          .limit(1);
        if (!row) {
          return ok(c, { value: null, version: 0 });
        }
        return ok(c, {
          value: row.value,
          version: row.version,
          updatedAt: row.updatedAt.toISOString(),
        });
      });
    },
  );

  // 5. 写入通用键值存储（KV PUT，支持 expectedVersion=0、ifAbsent 与 CAS 乐观锁）
  router.openapi(
    createRoute({
      method: "put",
      path: "/storage/{appSlug}/kv/{key}",
      tags: ["MiniApps & JSONB Storage"],
      summary: "写入小程序键值（支持 ifAbsent 首次排他创建与 CAS 乐观锁更新）",
      request: {
        params: z.object({
          appSlug: AppSlugSchema,
          key: KvKeySchema,
        }),
        body: {
          required: true,
          content: {
            "application/json": { schema: KvPutRequestSchema },
          },
        },
      },
      responses: {
        200: {
          description: "更新后的键值与最新版本号",
          content: {
            "application/json": { schema: apiSuccessSchema(KvValueDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug, key } = c.req.valid("param");
      return scoped(c, appSlug, async (db) => {
        const body = c.req.valid("json");
        if (body.scope === "app" && user.role !== "admin") {
          throw new AppException("FORBIDDEN_ROLE", "仅平台管理员可写入应用全局键值");
        }
        c.get("limits").storageWriteLimiter.consume(user.id);
        assertJsonbSize(body.value, "键值 JSONB");
        if (
          Buffer.byteLength(JSON.stringify(body.value)) >
          deploymentLimits(c.get("config")).maxKvBytes
        )
          throw new AppException("PAYLOAD_TOO_LARGE", "键值超出实例上限");
        const ownerUserId = body.scope === "user" ? user.id : null;
        const expectedVersion = body.ifAbsent ? 0 : body.expectedVersion;
        const slotCond = kvSlotCondition(appSlug, body.scope, ownerUserId, key);

        // Case 1: expectedVersion === 0 或 ifAbsent -> 仅允许在键不存在时首次创建
        if (expectedVersion === 0) {
          const inserted = await db
            .insert(schema.miniappKv)
            .values({
              appSlug,
              scope: body.scope,
              ownerUserId,
              key,
              value: body.value,
              version: 1,
              updatedAt: new Date(),
            })
            .onConflictDoNothing()
            .returning();

          const created = inserted[0];
          if (!created) {
            const [current] = await db.select().from(schema.miniappKv).where(slotCond).limit(1);
            throw new AppException(
              "CONFLICT_VERSION",
              "该键值已存在或被其他请求抢先创建，请刷新后重试",
              {
                currentVersion: current?.version ?? 1,
                expectedVersion: 0,
              },
            );
          }

          return ok(c, {
            value: created.value,
            version: created.version,
            updatedAt: created.updatedAt.toISOString(),
          });
        }

        // Case 2: expectedVersion > 0 -> CAS 乐观锁条件更新
        if (typeof expectedVersion === "number" && expectedVersion > 0) {
          const updated = await db
            .update(schema.miniappKv)
            .set({
              value: body.value,
              version: sql`${schema.miniappKv.version} + 1`,
              updatedAt: new Date(),
            })
            .where(and(slotCond, eq(schema.miniappKv.version, expectedVersion)))
            .returning();

          const row = updated[0];
          if (!row) {
            const [current] = await db.select().from(schema.miniappKv).where(slotCond).limit(1);
            throw new AppException("CONFLICT_VERSION", "该记录已被其他成员更新，请刷新后重试", {
              currentVersion: current?.version ?? 0,
              expectedVersion,
            });
          }

          return ok(c, {
            value: row.value,
            version: row.version,
            updatedAt: row.updatedAt.toISOString(),
          });
        }

        // Case 3: 未传 expectedVersion -> 基于 uq_miniapp_kv_slot 约束执行原子 Upsert
        const serialized = JSON.stringify(body.value ?? null);
        const rawRes = await db.execute(sql`
        INSERT INTO "miniapp_kv" ("app_slug", "scope", "owner_user_id", "key", "value", "version", "updated_at")
        VALUES (${appSlug}, ${body.scope}, ${ownerUserId}, ${key}, ${serialized}::jsonb, 1, now())
        ON CONFLICT ON CONSTRAINT "uq_miniapp_kv_slot"
        DO UPDATE SET
          "value" = EXCLUDED."value",
          "version" = "miniapp_kv"."version" + 1,
          "updated_at" = now()
        RETURNING "value", "version", "updated_at"
      `);

        const rows = Array.isArray(rawRes)
          ? rawRes
          : ((rawRes as unknown as { rows?: unknown[] }).rows ?? []);
        const first = rows[0] as
          | { value: unknown; version: number; updated_at: Date | string }
          | undefined;

        if (!first) {
          throw new AppException("INTERNAL_ERROR", "写入键值失败");
        }

        const updatedIso =
          first.updated_at instanceof Date
            ? first.updated_at.toISOString()
            : new Date(first.updated_at).toISOString();

        return ok(c, {
          value: first.value,
          version: Number(first.version),
          updatedAt: updatedIso,
        });
      });
    },
  );

  // 6. 删除通用键值（KV DELETE）
  router.openapi(
    createRoute({
      method: "delete",
      path: "/storage/{appSlug}/kv/{key}",
      tags: ["MiniApps & JSONB Storage"],
      summary: "删除小程序指定键值",
      request: {
        params: z.object({
          appSlug: AppSlugSchema,
          key: KvKeySchema,
        }),
        query: z.object({
          scope: KvScopeSchema.default("user"),
        }),
      },
      responses: {
        200: {
          description: "删除成功",
          content: {
            "application/json": {
              schema: apiSuccessSchema(z.object({ deleted: z.boolean() })),
            },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug, key } = c.req.valid("param");
      return scoped(c, appSlug, async (db) => {
        const { scope } = c.req.valid("query");
        if (scope === "app" && user.role !== "admin") {
          throw new AppException("FORBIDDEN_ROLE", "仅平台管理员可删除应用全局键值");
        }
        c.get("limits").storageWriteLimiter.consume(user.id);
        const ownerUserId = scope === "user" ? user.id : null;
        const deleted = await db
          .delete(schema.miniappKv)
          .where(kvSlotCondition(appSlug, scope, ownerUserId, key))
          .returning({ id: schema.miniappKv.id });

        return ok(c, { deleted: deleted.length > 0 });
      });
    },
  );

  // 7. 查询共享集合列表（过滤 AST + 读 ACL + 确定性 NULLS LAST 排序与 v2 游标）
  router.openapi(
    createRoute({
      method: "get",
      path: "/storage/{appSlug}/collections/{collection}",
      tags: ["MiniApps & JSONB Storage"],
      summary: "查询小程序结构化共享集合",
      request: {
        params: z.object({
          appSlug: AppSlugSchema,
          collection: CollectionNameSchema,
        }),
        query: CollectionQuerySchema,
      },
      responses: {
        200: {
          description: "分页记录列表",
          content: {
            "application/json": {
              schema: apiPaginatedSuccessSchema(CollectionRecordDtoSchema),
            },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug, collection } = c.req.valid("param");
      return scoped(c, appSlug, async (db) => {
        const query = c.req.valid("query");
        const conditions: SQL[] = [
          eq(schema.miniappRecords.appSlug, appSlug),
          eq(schema.miniappRecords.collection, collection),
        ];
        if (query.mineOnly) {
          conditions.push(eq(schema.miniappRecords.createdBy, user.id));
        }
        const aclCondition = readAclCondition(user);
        if (aclCondition) conditions.push(aclCondition);
        const limits = queryLimits(c, deploymentLimits(c.get("config")));
        conditions.push(...compileFilter(limits, query.filter));

        const dataSegments = parseDataOrderBy(query.orderBy);
        const projection = dataSegments ? buildSortProjection(dataSegments, query.sortType) : null;

        if (query.cursor) {
          const cursor = decodeCollectionCursor(limits, query.cursor, {
            orderBy: query.orderBy,
            sortType: query.sortType,
            order: query.order,
          });
          conditions.push(
            buildCursorPredicate(cursor, {
              orderBy: query.orderBy,
              sortType: query.sortType,
              order: query.order,
              projection,
            }),
          );
        }

        const orderClauses: SQL[] = [];
        if (query.orderBy === "createdAt") {
          orderClauses.push(
            query.order === "desc"
              ? desc(schema.miniappRecords.createdAt)
              : asc(schema.miniappRecords.createdAt),
            query.order === "desc" ? desc(schema.miniappRecords.id) : asc(schema.miniappRecords.id),
          );
        } else if (query.orderBy === "updatedAt") {
          orderClauses.push(
            query.order === "desc"
              ? desc(schema.miniappRecords.updatedAt)
              : asc(schema.miniappRecords.updatedAt),
            query.order === "desc" ? desc(schema.miniappRecords.id) : asc(schema.miniappRecords.id),
          );
        } else {
          if (!projection) validationError("排序投影缺失");
          orderClauses.push(
            sql`(${projection} IS NULL) ASC`,
            sql`${projection} ${query.order === "desc" ? sql`DESC` : sql`ASC`}`,
            query.order === "desc" ? desc(schema.miniappRecords.id) : asc(schema.miniappRecords.id),
          );
        }

        const fetched = await db
          .select({
            record: schema.miniappRecords,
            createdMicro: sql<string>`to_char(${schema.miniappRecords.createdAt} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`,
            updatedMicro: sql<string>`to_char(${schema.miniappRecords.updatedAt} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`,
            sortValue: projection
              ? sql<string | null>`(${projection})::text`
              : sql<string | null>`null::text`,
          })
          .from(schema.miniappRecords)
          .where(and(...conditions))
          .orderBy(...orderClauses)
          .limit(query.limit + 1);

        const hasMore = fetched.length > query.limit;
        const pageRows = hasMore ? fetched.slice(0, query.limit) : fetched;
        const authorIds: string[] = [];
        for (const row of pageRows) {
          authorIds.push(row.record.createdBy, row.record.updatedBy);
        }
        const authorMap = await loadAuthorMap(db, authorIds);

        const lastRow = pageRows[pageRows.length - 1];
        let nextCursor: string | null = null;
        if (hasMore && lastRow) {
          let val: unknown = null;
          let isNull = false;
          if (query.orderBy === "createdAt") {
            val = lastRow.createdMicro;
          } else if (query.orderBy === "updatedAt") {
            val = lastRow.updatedMicro;
          } else if (lastRow.sortValue === null) {
            val = null;
            isNull = true;
          } else if (query.sortType === "number") {
            const numericValue = Number(lastRow.sortValue);
            val = Number.isFinite(numericValue) ? numericValue : lastRow.sortValue;
          } else {
            val = lastRow.sortValue;
          }
          nextCursor = encodeCollectionCursor(limits, {
            v: 2,
            orderBy: query.orderBy,
            sortType: query.sortType,
            order: query.order,
            val,
            isNull,
            id: lastRow.record.id,
          });
        }

        return okPaginated(
          c,
          pageRows.map((row) => toRecordDto(row.record, authorMap)),
          { nextCursor, hasMore },
        );
      });
    },
  );

  // 8. 统计共享集合记录数量（复用过滤 AST、mineOnly 与读 ACL）
  router.openapi(
    createRoute({
      method: "get",
      path: "/storage/{appSlug}/collections/{collection}/count",
      tags: ["MiniApps & JSONB Storage"],
      summary: "统计小程序共享集合中符合条件的记录数量",
      request: {
        params: z.object({
          appSlug: AppSlugSchema,
          collection: CollectionNameSchema,
        }),
        query: CollectionCountQuerySchema,
      },
      responses: {
        200: {
          description: "记录数量统计",
          content: {
            "application/json": {
              schema: apiSuccessSchema(z.object({ count: z.number().int().nonnegative() })),
            },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug, collection } = c.req.valid("param");
      return scoped(c, appSlug, async (db) => {
        const query = c.req.valid("query");
        const conditions: SQL[] = [
          eq(schema.miniappRecords.appSlug, appSlug),
          eq(schema.miniappRecords.collection, collection),
        ];
        if (query.mineOnly) {
          conditions.push(eq(schema.miniappRecords.createdBy, user.id));
        }
        const aclCondition = readAclCondition(user);
        if (aclCondition) conditions.push(aclCondition);
        const limits = queryLimits(c, deploymentLimits(c.get("config")));
        conditions.push(...compileFilter(limits, query.filter));
        const [row] = await db
          .select({ n: count() })
          .from(schema.miniappRecords)
          .where(and(...conditions));
        return ok(c, { count: Number(row?.n ?? 0) });
      });
    },
  );

  // 9. 增量变更查询（读 ACL 过滤 + serverTime）
  router.openapi(
    createRoute({
      method: "get",
      path: "/storage/{appSlug}/collections/{collection}/changes",
      tags: ["MiniApps & JSONB Storage"],
      summary: "查询指定集合在某个时间点之后更新的记录变更",
      request: {
        params: z.object({
          appSlug: AppSlugSchema,
          collection: CollectionNameSchema,
        }),
        query: CollectionChangesQuerySchema,
      },
      responses: {
        200: {
          description: "集合变更列表",
          content: {
            "application/json": { schema: CollectionChangesResponseSchema },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug, collection } = c.req.valid("param");
      return scoped(c, appSlug, async (db) => {
        const query = c.req.valid("query");
        if (Number.isNaN(Date.parse(query.since))) {
          throw new AppException("VALIDATION_FAILED", "since 时间无效");
        }
        const serverTime = new Date();
        const conditions: SQL[] = [
          eq(schema.miniappRecords.appSlug, appSlug),
          eq(schema.miniappRecords.collection, collection),
          sql`${schema.miniappRecords.updatedAt} > ${query.since}::timestamptz`,
        ];
        const aclCondition = readAclCondition(user);
        if (aclCondition) conditions.push(aclCondition);
        const rows = await db
          .select({
            id: schema.miniappRecords.id,
            version: schema.miniappRecords.version,
            updatedAt: schema.miniappRecords.updatedAt,
          })
          .from(schema.miniappRecords)
          .where(and(...conditions))
          .orderBy(asc(schema.miniappRecords.updatedAt), asc(schema.miniappRecords.id))
          .limit(query.limit);
        return c.json(
          {
            ok: true as const,
            data: rows.map((row) => ({
              recordId: row.id,
              version: row.version,
              updatedAt: row.updatedAt.toISOString(),
            })),
            meta: { serverTime: serverTime.toISOString() },
          },
          200,
        );
      });
    },
  );

  // 10. 集合变更事件流（SSE，不在 scoped 事务内持有流）
  router.openapi(
    createRoute({
      method: "get",
      path: "/storage/{appSlug}/collections/{collection}/events",
      tags: ["MiniApps & JSONB Storage"],
      summary: "订阅指定集合的实时变更事件流",
      request: {
        params: z.object({
          appSlug: AppSlugSchema,
          collection: CollectionNameSchema,
        }),
      },
      responses: {
        200: {
          description: "服务器推送事件流",
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const session = c.get("session");
      const { appSlug, collection } = c.req.valid("param");
      const db = c.get("db");
      await verifyScopeOnce(c, db, appSlug, { requireRegistered: true, allowShell: true });

      const expiresAt = session
        ? Math.min(
            session.expiresAt.getTime(),
            (session.absoluteExpiresAt ?? session.expiresAt).getTime(),
          )
        : Date.now() + 3600_000;

      const encoder = new TextEncoder();
      let controller: ReadableStreamDefaultController<Uint8Array> | null = null;
      let heartbeat: ReturnType<typeof setInterval> | null = null;
      let closed = false;
      let revalidating = false;
      let subscription: CollectionEventSubscription | null = null;

      function stopHeartbeat() {
        if (heartbeat !== null) {
          clearInterval(heartbeat);
          heartbeat = null;
        }
      }

      function removeAbortListener() {
        c.req.raw.signal.removeEventListener("abort", onAbort);
      }

      function closeController() {
        try {
          controller?.close();
        } catch {
          controller = null;
        }
      }

      function teardown() {
        stopHeartbeat();
        subscription?.close();
        subscription = null;
        removeAbortListener();
      }

      function terminateStream() {
        if (closed) return;
        closed = true;
        teardown();
        closeController();
      }

      function onAbort() {
        terminateStream();
      }

      async function revalidateSession(): Promise<boolean> {
        if (Date.now() >= expiresAt) return false;
        if (!session) return false;
        const [live] = await db
          .select({ role: schema.users.role })
          .from(schema.users)
          .innerJoin(schema.sessions, eq(schema.users.id, schema.sessions.userId))
          .where(
            and(
              eq(schema.users.id, user.id),
              eq(schema.users.status, "active"),
              eq(schema.sessions.id, session.id),
              eq(schema.sessions.sessionEpoch, schema.users.authzRevocationEpoch),
              gt(schema.sessions.expiresAt, sql`clock_timestamp()`),
              gt(schema.sessions.absoluteExpiresAt, sql`clock_timestamp()`),
            ),
          )
          .limit(1);
        return Boolean(live && live.role === user.role);
      }

      subscription = subscribeCollectionEvents({
        appSlug,
        collection,
        userId: user.id,
        role: user.role,
        sessionId: session?.id ?? null,
        expiresAt,
        onEvent: (event) => {
          if (closed || !controller) return;
          try {
            controller.enqueue(encoder.encode(`data: ${JSON.stringify(event)}\n\n`));
          } catch {
            closed = true;
            teardown();
          }
        },
        onClose: () => {
          if (closed) return;
          closed = true;
          stopHeartbeat();
          subscription = null;
          removeAbortListener();
          closeController();
        },
      });

      const stream = new ReadableStream<Uint8Array>({
        start(streamController) {
          controller = streamController;
          const timer = setInterval(() => {
            if (closed || !controller) return;
            if (Date.now() >= expiresAt) {
              terminateStream();
              return;
            }
            if (revalidating) return;
            revalidating = true;
            void revalidateSession()
              .then((stillValid) => {
                if (closed || !controller) return;
                if (!stillValid) {
                  terminateStream();
                  return;
                }
                try {
                  controller.enqueue(encoder.encode(": ping\n\n"));
                } catch {
                  closed = true;
                  teardown();
                }
              })
              .catch(() => {
                terminateStream();
              })
              .finally(() => {
                revalidating = false;
              });
          }, 25000);
          timer.unref();
          heartbeat = timer;
        },
        cancel() {
          if (closed) return;
          closed = true;
          teardown();
        },
      });

      if (c.req.raw.signal.aborted) onAbort();
      else c.req.raw.signal.addEventListener("abort", onAbort, { once: true });

      return createRawResponse(c, stream, {
        status: 200,
        headers: {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "private, no-store, no-transform",
          "X-Accel-Buffering": "no",
          "Referrer-Policy": "no-referrer",
          "X-Content-Type-Options": "nosniff",
        },
      });
    },
  );

  // 11. 读取单条集合记录（读 ACL 不可见时统一 404）
  router.openapi(
    createRoute({
      method: "get",
      path: "/storage/{appSlug}/collections/{collection}/{recordId}",
      tags: ["MiniApps & JSONB Storage"],
      summary: "按记录 ID 读取小程序结构化共享集合中的单条记录",
      request: {
        params: z.object({
          appSlug: AppSlugSchema,
          collection: CollectionNameSchema,
          recordId: z.string().uuid(),
        }),
      },
      responses: {
        200: {
          description: "集合记录详情",
          content: {
            "application/json": { schema: apiSuccessSchema(CollectionRecordDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug, collection, recordId } = c.req.valid("param");
      return scoped(c, appSlug, async (db) => {
        const [record] = await db
          .select()
          .from(schema.miniappRecords)
          .where(
            and(
              eq(schema.miniappRecords.id, recordId),
              eq(schema.miniappRecords.appSlug, appSlug),
              eq(schema.miniappRecords.collection, collection),
            ),
          )
          .limit(1);
        if (!record) notFoundRecord();
        if (!canReadRecord(user, record)) notFoundRecord();
        const authorMap = await loadAuthorMap(db, [record.createdBy, record.updatedBy]);
        return ok(c, toRecordDto(record, authorMap));
      });
    },
  );

  // 12. 新增共享集合记录（配额 + 幂等键 + 变更事件）
  router.openapi(
    createRoute({
      method: "post",
      path: "/storage/{appSlug}/collections/{collection}",
      tags: ["MiniApps & JSONB Storage"],
      summary: "在指定小程序集合中新增结构化 JSONB 记录",
      request: {
        params: z.object({
          appSlug: AppSlugSchema,
          collection: CollectionNameSchema,
        }),
        body: {
          required: true,
          content: {
            "application/json": { schema: CollectionCreateRequestSchema },
          },
        },
      },
      responses: {
        200: {
          description: "幂等重放的已有集合记录",
          content: {
            "application/json": { schema: apiSuccessSchema(CollectionRecordDtoSchema) },
          },
        },
        201: {
          description: "新建的集合记录",
          content: {
            "application/json": { schema: apiSuccessSchema(CollectionRecordDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug, collection } = c.req.valid("param");
      const outcome = await scoped(c, appSlug, async (db) => {
        c.get("limits").storageWriteLimiter.consume(user.id);
        const body = c.req.valid("json");
        assertJsonbSize(body.data, "集合记录 data");
        return db.transaction(async (tx) => {
          await lockCollection(tx, appSlug, collection);
          const result = await insertRecordOnce(tx, {
            appSlug,
            collection,
            data: body.data,
            access: body.access,
            userId: user.id,
            idempotencyKey: body.idempotencyKey,
            beforeInsert: () =>
              assertCollectionQuota(
                collectionCeiling(
                  deploymentLimits(c.get("config")).maxCollectionRecords,
                  c.req.query("maxRecords"),
                ),
                tx,
                appSlug,
                collection,
              ),
          });
          return {
            record: result.record,
            created: result.created,
            event: result.created
              ? ({
                  type: "created",
                  recordId: result.record.id,
                  version: result.record.version,
                  updatedAt: result.record.updatedAt.toISOString(),
                  access: result.record.accessPolicy,
                  createdById: result.record.createdBy,
                } satisfies CollectionEventPayload)
              : null,
          };
        });
      });
      if (outcome.event) publishCollectionEvent(appSlug, collection, outcome.event);
      const authorMap = await loadAuthorMap(c.get("db"), [
        outcome.record.createdBy,
        outcome.record.updatedBy,
      ]);
      const dto = toRecordDto(outcome.record, authorMap);
      if (outcome.created) return ok(c, dto, 201);
      return ok(c, dto);
    },
  );

  // 13. 批量原子操作（1..50 个 create/update/delete）
  router.openapi(
    createRoute({
      method: "post",
      path: "/storage/{appSlug}/collections/{collection}/batch",
      tags: ["MiniApps & JSONB Storage"],
      summary: "在单个事务中原子执行集合批量操作",
      request: {
        params: z.object({
          appSlug: AppSlugSchema,
          collection: CollectionNameSchema,
        }),
        body: {
          required: true,
          content: {
            "application/json": { schema: CollectionBatchRequestSchema },
          },
        },
      },
      responses: {
        200: {
          description: "批量操作结果",
          content: {
            "application/json": { schema: BatchResponseSchema },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug, collection } = c.req.valid("param");
      const outcome = await scoped(c, appSlug, async (db) => {
        c.get("limits").storageWriteLimiter.consume(user.id);
        const body = c.req.valid("json");
        return db.transaction(async (tx) => {
          await lockCollection(tx, appSlug, collection);
          const [countRow] = await tx
            .select({ n: count() })
            .from(schema.miniappRecords)
            .where(
              and(
                eq(schema.miniappRecords.appSlug, appSlug),
                eq(schema.miniappRecords.collection, collection),
              ),
            );
          let recordCount = Number(countRow?.n ?? 0);
          const results: BatchOperationResult[] = [];
          const events: CollectionEventPayload[] = [];
          for (const operation of body.operations) {
            if (operation.op === "create") {
              assertJsonbSize(operation.data, "集合记录 data");
              const inserted = await insertRecordOnce(tx, {
                appSlug,
                collection,
                data: operation.data,
                access: operation.access,
                userId: user.id,
                idempotencyKey: operation.idempotencyKey,
                beforeInsert: () => {
                  const quota = collectionCeiling(
                    deploymentLimits(c.get("config")).maxCollectionRecords,
                    c.req.query("maxRecords"),
                  );
                  if (recordCount >= quota) {
                    throw new AppException(
                      "RECORD_QUOTA_EXCEEDED",
                      `集合记录数量已达 ${quota} 条上限`,
                    );
                  }
                },
              });
              if (inserted.created) {
                recordCount += 1;
                events.push({
                  type: "created",
                  recordId: inserted.record.id,
                  version: inserted.record.version,
                  updatedAt: inserted.record.updatedAt.toISOString(),
                  access: inserted.record.accessPolicy,
                  createdById: inserted.record.createdBy,
                });
              }
              results.push({
                op: "create",
                record: inserted.record,
                created: inserted.created,
              });
            } else if (operation.op === "update") {
              const [existing] = await tx
                .select()
                .from(schema.miniappRecords)
                .where(
                  and(
                    eq(schema.miniappRecords.id, operation.id),
                    eq(schema.miniappRecords.appSlug, appSlug),
                    eq(schema.miniappRecords.collection, collection),
                  ),
                )
                .for("update");
              if (!existing) notFoundRecord();
              assertPatchAllowed(user, existing, operation.access !== undefined);
              const nextData = mergeRecordData(existing.data, operation.patch, operation.mode);
              assertJsonbSize(nextData, "更新后的集合记录 data");
              if (
                operation.expectedVersion !== undefined &&
                operation.expectedVersion !== existing.version
              ) {
                throw new AppException("CONFLICT_VERSION", "该记录已被其他成员更新，请刷新后重试", {
                  currentVersion: existing.version,
                  expectedVersion: operation.expectedVersion,
                });
              }
              const nextAccess = operation.access ?? existing.accessPolicy;
              const [updated] = await tx
                .update(schema.miniappRecords)
                .set({
                  data: nextData,
                  accessPolicy: nextAccess,
                  updatedBy: user.id,
                  version: existing.version + 1,
                  updatedAt: new Date(),
                })
                .where(eq(schema.miniappRecords.id, existing.id))
                .returning();
              if (!updated) throw new AppException("INTERNAL_ERROR", "保存集合记录失败");
              events.push({
                type: "updated",
                recordId: updated.id,
                version: updated.version,
                updatedAt: updated.updatedAt.toISOString(),
                access: updated.accessPolicy,
                createdById: updated.createdBy,
              });
              results.push({ op: "update", record: updated });
            } else {
              const [existing] = await tx
                .select()
                .from(schema.miniappRecords)
                .where(
                  and(
                    eq(schema.miniappRecords.id, operation.id),
                    eq(schema.miniappRecords.appSlug, appSlug),
                    eq(schema.miniappRecords.collection, collection),
                  ),
                )
                .for("update");
              if (!existing) notFoundRecord();
              assertDeleteAllowed(user, existing);
              if (
                operation.expectedVersion !== undefined &&
                operation.expectedVersion !== existing.version
              ) {
                throw new AppException("CONFLICT_VERSION", "该记录已被其他成员更新，请刷新后重试", {
                  currentVersion: existing.version,
                  expectedVersion: operation.expectedVersion,
                });
              }
              await tx
                .delete(schema.miniappRecords)
                .where(eq(schema.miniappRecords.id, existing.id));
              recordCount = Math.max(0, recordCount - 1);
              events.push({
                type: "deleted",
                recordId: existing.id,
                version: existing.version,
                updatedAt: new Date().toISOString(),
                access: existing.accessPolicy,
                createdById: existing.createdBy,
              });
              results.push({ op: "delete", id: existing.id, deleted: true });
            }
          }
          return { results, events };
        });
      });
      for (const event of outcome.events) publishCollectionEvent(appSlug, collection, event);
      const authorIds: string[] = [];
      for (const result of outcome.results) {
        if (result.op !== "delete") {
          authorIds.push(result.record.createdBy, result.record.updatedBy);
        }
      }
      const authorMap = await loadAuthorMap(c.get("db"), authorIds);
      const results = outcome.results.map((result) => {
        if (result.op === "delete") {
          return { op: "delete" as const, id: result.id, deleted: true as const };
        }
        if (result.op === "create") {
          return {
            op: "create" as const,
            record: toRecordDto(result.record, authorMap),
            created: result.created,
          };
        }
        return {
          op: "update" as const,
          record: toRecordDto(result.record, authorMap),
        };
      });
      return ok(c, { results });
    },
  );

  // 14. 更新集合记录（访问策略 ACL + CAS + 变更事件）
  router.openapi(
    createRoute({
      method: "patch",
      path: "/storage/{appSlug}/collections/{collection}/{recordId}",
      tags: ["MiniApps & JSONB Storage"],
      summary: "更新集合记录（支持 shallow_merge、replace、访问策略与 CAS 乐观锁）",
      request: {
        params: z.object({
          appSlug: AppSlugSchema,
          collection: CollectionNameSchema,
          recordId: z.string().uuid(),
        }),
        body: {
          required: true,
          content: {
            "application/json": { schema: CollectionPatchRequestSchema },
          },
        },
      },
      responses: {
        200: {
          description: "更新后的集合记录",
          content: {
            "application/json": { schema: apiSuccessSchema(CollectionRecordDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug, collection, recordId } = c.req.valid("param");
      const body = c.req.valid("json");
      const updated = await scoped(c, appSlug, async (db) => {
        c.get("limits").storageWriteLimiter.consume(user.id);
        return db.transaction(async (tx) => {
          const [existing] = await tx
            .select()
            .from(schema.miniappRecords)
            .where(
              and(
                eq(schema.miniappRecords.id, recordId),
                eq(schema.miniappRecords.appSlug, appSlug),
                eq(schema.miniappRecords.collection, collection),
              ),
            )
            .for("update");
          if (!existing) notFoundRecord();
          assertPatchAllowed(user, existing, body.access !== undefined);
          const nextData = mergeRecordData(existing.data, body.patch, body.mode);
          assertJsonbSize(nextData, "更新后的集合记录 data");
          if (body.expectedVersion !== undefined && body.expectedVersion !== existing.version) {
            throw new AppException("CONFLICT_VERSION", "该记录已被其他成员更新，请刷新后重试", {
              currentVersion: existing.version,
              expectedVersion: body.expectedVersion,
            });
          }
          const nextAccess = body.access ?? existing.accessPolicy;
          const [record] = await tx
            .update(schema.miniappRecords)
            .set({
              data: nextData,
              accessPolicy: nextAccess,
              updatedBy: user.id,
              version: existing.version + 1,
              updatedAt: new Date(),
            })
            .where(eq(schema.miniappRecords.id, existing.id))
            .returning();
          if (!record) throw new AppException("INTERNAL_ERROR", "保存集合记录失败");
          return record;
        });
      });
      publishCollectionEvent(appSlug, collection, {
        type: "updated",
        recordId: updated.id,
        version: updated.version,
        updatedAt: updated.updatedAt.toISOString(),
        access: updated.accessPolicy,
        createdById: updated.createdBy,
      });
      const authorMap = await loadAuthorMap(c.get("db"), [updated.createdBy, updated.updatedBy]);
      return ok(c, toRecordDto(updated, authorMap));
    },
  );

  // 15. 删除集合记录（创建者或 admin 可删，私有记录统一 404）
  router.openapi(
    createRoute({
      method: "delete",
      path: "/storage/{appSlug}/collections/{collection}/{recordId}",
      tags: ["MiniApps & JSONB Storage"],
      summary: "删除指定集合记录（仅创建者本人或 admin 可执行）",
      request: {
        params: z.object({
          appSlug: AppSlugSchema,
          collection: CollectionNameSchema,
          recordId: z.string().uuid(),
        }),
      },
      responses: {
        200: {
          description: "删除成功",
          content: {
            "application/json": {
              schema: apiSuccessSchema(z.object({ deleted: z.literal(true) })),
            },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug, collection, recordId } = c.req.valid("param");
      const deletedRecord = await scoped(c, appSlug, async (db) => {
        c.get("limits").storageWriteLimiter.consume(user.id);
        return db.transaction(async (tx) => {
          const [existing] = await tx
            .select()
            .from(schema.miniappRecords)
            .where(
              and(
                eq(schema.miniappRecords.id, recordId),
                eq(schema.miniappRecords.appSlug, appSlug),
                eq(schema.miniappRecords.collection, collection),
              ),
            )
            .for("update");
          if (!existing) notFoundRecord();
          assertDeleteAllowed(user, existing);
          await tx.delete(schema.miniappRecords).where(eq(schema.miniappRecords.id, existing.id));
          return existing;
        });
      });
      publishCollectionEvent(appSlug, collection, {
        type: "deleted",
        recordId: deletedRecord.id,
        version: deletedRecord.version,
        updatedAt: new Date().toISOString(),
        access: deletedRecord.accessPolicy,
        createdById: deletedRecord.createdBy,
      });
      return ok(c, { deleted: true as const });
    },
  );

  return router;
}
