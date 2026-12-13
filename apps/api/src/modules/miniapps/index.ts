import {
  type AppLobbySocialSummary,
  AppSlugSchema,
  CollectionCreateRequestSchema,
  CollectionNameSchema,
  CollectionPatchRequestSchema,
  CollectionQuerySchema,
  CollectionRecordDtoSchema,
  FavoriteToggleRequestSchema,
  KvKeySchema,
  KvPutRequestSchema,
  KvScopeSchema,
  KvValueDtoSchema,
  LobbyMetaDtoSchema,
  apiPaginatedSuccessSchema,
  apiSuccessSchema,
} from "@daydream/contracts";
import { createRoute, z } from "@hono/zod-openapi";
import { and, asc, count, desc, eq, inArray, isNull, or, sql } from "drizzle-orm";
import * as schema from "../../db/schema/index.js";
import {
  AppException,
  assertJsonbSize,
  decodeKeysetCursor,
  encodeKeysetCursor,
  ok,
  okPaginated,
} from "../../lib/http.js";
import { createOpenApiRouter, openApiErrorResponses } from "../../lib/openapi.js";
import { formal, scoped } from "../../lib/scope.js";
import { requireAuthUser } from "../../middlewares/auth-guard.js";

function avatarUrlFromFileId(fileId: string | null | undefined): string | null {
  return fileId ? `/api/v1/files/${fileId}` : null;
}

export function createMiniAppsModule() {
  const router = createOpenApiRouter();

  // 1. 大堂个人常用收藏与各小程序评论/表态聚合摘要
  router.openapi(
    createRoute({
      method: "get",
      path: "/miniapps/lobby-meta",
      tags: ["MiniApps & JSONB Storage"],
      summary: "获取当前成员收藏排序及全部小程序的评论计数与 4 类 SVG 表态聚合",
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

      const commentCounts = await db
        .select({
          appSlug: schema.miniappComments.appSlug,
          total: count(),
        })
        .from(schema.miniappComments)
        .where(
          and(
            eq(schema.miniappComments.targetKey, "root"),
            isNull(schema.miniappComments.deletedAt),
            sql`${schema.miniappComments.appSlug} not like 'sbx-%'`,
          ),
        )
        .groupBy(schema.miniappComments.appSlug);

      const reactionCounts = await db
        .select({
          appSlug: schema.miniappReactions.appSlug,
          reactionType: schema.miniappReactions.reactionType,
          total: count(),
        })
        .from(schema.miniappReactions)
        .where(
          and(
            eq(schema.miniappReactions.targetKey, "root"),
            sql`${schema.miniappReactions.appSlug} not like 'sbx-%'`,
          ),
        )
        .groupBy(schema.miniappReactions.appSlug, schema.miniappReactions.reactionType);

      const viewerReactions = await db
        .select({
          appSlug: schema.miniappReactions.appSlug,
          reactionType: schema.miniappReactions.reactionType,
        })
        .from(schema.miniappReactions)
        .where(
          and(
            eq(schema.miniappReactions.targetKey, "root"),
            eq(schema.miniappReactions.userId, user.id),
            sql`${schema.miniappReactions.appSlug} not like 'sbx-%'`,
          ),
        );

      const appsMap: Record<string, AppLobbySocialSummary> = Object.create(null);
      const ensureAppEntry = (slug: string): AppLobbySocialSummary => {
        let entry = appsMap[slug];
        if (!entry) {
          entry = {
            commentCount: 0,
            reactions: {
              counts: { flame: 0, sparkles: 0, thumb_up: 0, heart: 0 },
              viewerReacted: [],
            },
          };
          appsMap[slug] = entry;
        }
        return entry;
      };

      for (const row of commentCounts) {
        ensureAppEntry(row.appSlug).commentCount = Number(row.total);
      }
      for (const row of reactionCounts) {
        ensureAppEntry(row.appSlug).reactions.counts[row.reactionType] = Number(row.total);
      }
      for (const row of viewerReactions) {
        const list = ensureAppEntry(row.appSlug).reactions.viewerReacted;
        if (!list.includes(row.reactionType)) {
          list.push(row.reactionType);
        }
      }

      return ok(c, {
        favorites: favRows.map((f) => f.appSlug),
        apps: appsMap,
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

  // 3. 读取通用键值存储（KV GET）
  router.openapi(
    createRoute({
      method: "get",
      path: "/storage/{appSlug}/kv/{key}",
      tags: ["MiniApps & JSONB Storage"],
      summary: "读取小程序个人偏好或应用全局单例键值（不存在时返回 version: 0）",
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

        const slotCond =
          scope === "app"
            ? and(
                eq(schema.miniappKv.appSlug, appSlug),
                eq(schema.miniappKv.scope, "app"),
                isNull(schema.miniappKv.ownerUserId),
                eq(schema.miniappKv.key, key),
              )
            : and(
                eq(schema.miniappKv.appSlug, appSlug),
                eq(schema.miniappKv.scope, "user"),
                eq(schema.miniappKv.ownerUserId, user.id),
                eq(schema.miniappKv.key, key),
              );

        const [row] = await db.select().from(schema.miniappKv).where(slotCond).limit(1);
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

  // 4. 写入通用键值存储（KV PUT，支持 expectedVersion=0 首次并发保护与 CAS 乐观锁）
  router.openapi(
    createRoute({
      method: "put",
      path: "/storage/{appSlug}/kv/{key}",
      tags: ["MiniApps & JSONB Storage"],
      summary: "写入小程序键值（支持 expectedVersion: 0 首次排他创建与 CAS 乐观锁更新）",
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

        assertJsonbSize(body.value, "键值 JSONB");
        const ownerUserId = body.scope === "app" ? null : user.id;

        const slotCond =
          body.scope === "app"
            ? and(
                eq(schema.miniappKv.appSlug, appSlug),
                eq(schema.miniappKv.scope, "app"),
                isNull(schema.miniappKv.ownerUserId),
                eq(schema.miniappKv.key, key),
              )
            : and(
                eq(schema.miniappKv.appSlug, appSlug),
                eq(schema.miniappKv.scope, "user"),
                eq(schema.miniappKv.ownerUserId, user.id),
                eq(schema.miniappKv.key, key),
              );

        // Case 1: expectedVersion === 0 -> 仅允许在键不存在时首次创建，依赖 uq_miniapp_kv_slot UNIQUE NULLS NOT DISTINCT 原子判重
        if (body.expectedVersion === 0) {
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
                currentValue: current?.value ?? null,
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
        if (typeof body.expectedVersion === "number" && body.expectedVersion > 0) {
          const updated = await db
            .update(schema.miniappKv)
            .set({
              value: body.value,
              version: sql`${schema.miniappKv.version} + 1`,
              updatedAt: new Date(),
            })
            .where(and(slotCond, eq(schema.miniappKv.version, body.expectedVersion)))
            .returning();

          const row = updated[0];
          if (!row) {
            const [current] = await db.select().from(schema.miniappKv).where(slotCond).limit(1);
            throw new AppException("CONFLICT_VERSION", "该记录已被其他成员更新，请刷新后重试", {
              currentVersion: current?.version ?? 0,
              expectedVersion: body.expectedVersion,
              currentValue: current?.value ?? null,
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

  // 5. 删除通用键值（KV DELETE）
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

        const slotCond =
          scope === "app"
            ? and(
                eq(schema.miniappKv.appSlug, appSlug),
                eq(schema.miniappKv.scope, "app"),
                isNull(schema.miniappKv.ownerUserId),
                eq(schema.miniappKv.key, key),
              )
            : and(
                eq(schema.miniappKv.appSlug, appSlug),
                eq(schema.miniappKv.scope, "user"),
                eq(schema.miniappKv.ownerUserId, user.id),
                eq(schema.miniappKv.key, key),
              );

        const deleted = await db
          .delete(schema.miniappKv)
          .where(slotCond)
          .returning({ id: schema.miniappKv.id });

        return ok(c, { deleted: deleted.length > 0 });
      });
    },
  );

  // 6. 查询共享集合列表（JSONB @> GIN 参数化过滤 + 微秒级时间戳与完整 UUID 无损游标分页）
  router.openapi(
    createRoute({
      method: "get",
      path: "/storage/{appSlug}/collections/{collection}",
      tags: ["MiniApps & JSONB Storage"],
      summary: "查询小程序结构化共享集合（支持 JSONB @> GIN 过滤与无损复合游标分页）",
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

        const conditions = [
          eq(schema.miniappRecords.appSlug, appSlug),
          eq(schema.miniappRecords.collection, collection),
        ];

        if (query.mineOnly) {
          conditions.push(eq(schema.miniappRecords.createdBy, user.id));
        }

        if (query.filter) {
          let parsedFilter: unknown;
          try {
            parsedFilter = JSON.parse(query.filter);
          } catch {
            throw new AppException("VALIDATION_FAILED", "filter 参数必须是合法的 JSON 对象");
          }
          if (
            typeof parsedFilter !== "object" ||
            parsedFilter === null ||
            Array.isArray(parsedFilter)
          ) {
            throw new AppException("VALIDATION_FAILED", "filter 参数必须是 JSON 键值对象");
          }
          const filterJson = JSON.stringify(parsedFilter);
          // 参数化 JSONB @> 查询，直接命中 idx_records_data_gin，严禁拼接原始 SQL
          conditions.push(sql`${schema.miniappRecords.data} @> ${filterJson}::jsonb`);
        }

        if (query.cursor) {
          const decoded = decodeKeysetCursor(query.cursor);
          if (query.order === "desc") {
            conditions.push(
              or(
                sql`${schema.miniappRecords.createdAt} < ${decoded.timestampIso}::timestamptz`,
                and(
                  sql`${schema.miniappRecords.createdAt} = ${decoded.timestampIso}::timestamptz`,
                  sql`${schema.miniappRecords.id} < ${decoded.id}::uuid`,
                ),
              )!,
            );
          } else {
            conditions.push(
              or(
                sql`${schema.miniappRecords.createdAt} > ${decoded.timestampIso}::timestamptz`,
                and(
                  sql`${schema.miniappRecords.createdAt} = ${decoded.timestampIso}::timestamptz`,
                  sql`${schema.miniappRecords.id} > ${decoded.id}::uuid`,
                ),
              )!,
            );
          }
        }

        const orderClauses =
          query.order === "desc"
            ? [desc(schema.miniappRecords.createdAt), desc(schema.miniappRecords.id)]
            : [asc(schema.miniappRecords.createdAt), asc(schema.miniappRecords.id)];

        const fetched = await db
          .select({
            record: schema.miniappRecords,
            pgMicroIso: sql<string>`to_char(${schema.miniappRecords.createdAt} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`,
          })
          .from(schema.miniappRecords)
          .where(and(...conditions))
          .orderBy(...orderClauses)
          .limit(query.limit + 1);

        const hasMore = fetched.length > query.limit;
        const pageRows = hasMore ? fetched.slice(0, query.limit) : fetched;

        // 批量加载涉及的成员简要徽标
        const userIds = new Set<string>();
        for (const r of pageRows) {
          userIds.add(r.record.createdBy);
          userIds.add(r.record.updatedBy);
        }

        const authorMap = new Map<
          string,
          { id: string; displayName: string; avatarUrl: string | null }
        >();
        if (userIds.size > 0) {
          const authors = await db
            .select({
              id: schema.users.id,
              displayName: schema.users.displayName,
              validAvatarId: schema.files.id,
            })
            .from(schema.users)
            .leftJoin(schema.files, eq(schema.users.avatarFileId, schema.files.id))
            .where(inArray(schema.users.id, Array.from(userIds)));

          for (const a of authors) {
            authorMap.set(a.id, {
              id: a.id,
              displayName: a.displayName,
              avatarUrl: avatarUrlFromFileId(a.validAvatarId),
            });
          }
        }

        const lastRow = pageRows[pageRows.length - 1];
        const nextCursor =
          hasMore && lastRow ? encodeKeysetCursor(lastRow.pgMicroIso, lastRow.record.id) : null;

        return okPaginated(
          c,
          pageRows.map((item) => {
            const rec = item.record;
            const creator = authorMap.get(rec.createdBy) ?? {
              id: rec.createdBy,
              displayName: "未知成员",
              avatarUrl: null,
            };
            const updater = authorMap.get(rec.updatedBy) ?? creator;
            return {
              id: rec.id,
              appSlug: rec.appSlug,
              collection: rec.collection,
              data: rec.data,
              accessPolicy: rec.accessPolicy,
              createdBy: creator,
              updatedBy: updater,
              version: rec.version,
              createdAt: rec.createdAt.toISOString(),
              updatedAt: rec.updatedAt.toISOString(),
            };
          }),
          { nextCursor, hasMore },
        );
      });
    },
  );

  // 7. 新增共享集合记录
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
      return scoped(c, appSlug, async (db) => {
        const { data } = c.req.valid("json");

        if (data._acl !== undefined && data._acl !== "owner_only" && data._acl !== "members") {
          throw new AppException("VALIDATION_FAILED", "data._acl 仅支持 'owner_only' 或 'members'");
        }

        const accessPolicy = data._acl === "owner_only" ? "owner_only" : "members";
        const normalizedData: Record<string, unknown> =
          accessPolicy === "owner_only" ? { ...data, _acl: "owner_only" } : { ...data };

        assertJsonbSize(normalizedData, "集合记录 data");

        const [created] = await db
          .insert(schema.miniappRecords)
          .values({
            appSlug,
            collection,
            data: normalizedData,
            accessPolicy,
            createdBy: user.id,
            updatedBy: user.id,
            version: 1,
          })
          .returning();

        if (!created) {
          throw new AppException("INTERNAL_ERROR", "创建集合记录失败");
        }

        const [validAvatar] = user.avatarFileId
          ? await db
              .select({ id: schema.files.id })
              .from(schema.files)
              .where(eq(schema.files.id, user.avatarFileId))
              .limit(1)
          : [];

        const badge = {
          id: user.id,
          displayName: user.displayName,
          avatarUrl: avatarUrlFromFileId(validAvatar?.id),
        };

        return ok(
          c,
          {
            id: created.id,
            appSlug: created.appSlug,
            collection: created.collection,
            data: created.data,
            accessPolicy: created.accessPolicy,
            createdBy: badge,
            updatedBy: badge,
            version: created.version,
            createdAt: created.createdAt.toISOString(),
            updatedAt: created.updatedAt.toISOString(),
          },
          201,
        );
      });
    },
  );

  // 8. 局部合并或完整替换更新集合记录（严格保持 owner_only 服务端授权策略与 CAS 409）
  router.openapi(
    createRoute({
      method: "patch",
      path: "/storage/{appSlug}/collections/{collection}/{recordId}",
      tags: ["MiniApps & JSONB Storage"],
      summary: "更新集合记录（支持 shallow_merge 原子合并、replace 替换与 CAS 乐观锁）",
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
      return scoped(c, appSlug, async (db) => {
        const body = c.req.valid("json");

        const updated = await db.transaction(async (tx) => {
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

          if (!existing) {
            throw new AppException("RESOURCE_NOT_FOUND", "目标集合记录不存在");
          }

          const isCurrentlyOwnerOnly =
            existing.accessPolicy === "owner_only" || existing.data?._acl === "owner_only";

          // 服务端依据已存策略和创建人授权：owner_only 记录仅创建者本人可修改
          if (isCurrentlyOwnerOnly && existing.createdBy !== user.id) {
            throw new AppException("FORBIDDEN_ROLE", "该记录已设为仅创建者本人可修改");
          }

          if (body.patch._acl !== undefined) {
            if (body.patch._acl !== "owner_only" && body.patch._acl !== "members") {
              throw new AppException(
                "VALIDATION_FAILED",
                "patch._acl 仅支持 'owner_only' 或 'members'",
              );
            }
            if (existing.createdBy !== user.id) {
              throw new AppException("FORBIDDEN_ROLE", "仅记录创建者可变更记录访问权限策略");
            }
          }

          const nextPolicy: "members" | "owner_only" =
            existing.createdBy === user.id &&
            (body.patch._acl === "owner_only" || body.patch._acl === "members")
              ? body.patch._acl
              : isCurrentlyOwnerOnly
                ? "owner_only"
                : "members";

          const { _acl: _ignoredPatchAcl, ...cleanPatch } = body.patch;
          const patchPayload: Record<string, unknown> =
            nextPolicy === "owner_only" ? { ...cleanPatch, _acl: "owner_only" } : cleanPatch;

          const mergedRaw =
            body.mode === "replace" ? patchPayload : { ...existing.data, ...patchPayload };
          const { _acl: _ignoredMergedAcl, ...mergedWithoutAcl } = mergedRaw;
          const previewMerged =
            nextPolicy === "members" && body.patch._acl === "members"
              ? mergedWithoutAcl
              : mergedRaw;
          assertJsonbSize(previewMerged, "更新后的集合记录 data");

          if (body.expectedVersion !== undefined && body.expectedVersion !== existing.version) {
            throw new AppException("CONFLICT_VERSION", "该记录已被其他成员更新，请刷新后重试", {
              currentVersion: existing.version,
              expectedVersion: body.expectedVersion,
              currentData: existing.data,
            });
          }

          const [record] = await tx
            .update(schema.miniappRecords)
            .set({
              data: previewMerged,
              accessPolicy: nextPolicy,
              updatedBy: user.id,
              version: existing.version + 1,
              updatedAt: new Date(),
            })
            .where(eq(schema.miniappRecords.id, existing.id))
            .returning();
          if (!record) throw new AppException("INTERNAL_ERROR", "保存集合记录失败");
          return record;
        });

        const authors = await db
          .select({
            id: schema.users.id,
            displayName: schema.users.displayName,
            validAvatarId: schema.files.id,
          })
          .from(schema.users)
          .leftJoin(schema.files, eq(schema.users.avatarFileId, schema.files.id))
          .where(inArray(schema.users.id, [updated.createdBy, updated.updatedBy]));

        const authorMap = new Map(
          authors.map((a) => [
            a.id,
            {
              id: a.id,
              displayName: a.displayName,
              avatarUrl: avatarUrlFromFileId(a.validAvatarId),
            },
          ]),
        );

        const creator = authorMap.get(updated.createdBy) ?? {
          id: updated.createdBy,
          displayName: "未知成员",
          avatarUrl: null,
        };
        const updater = authorMap.get(updated.updatedBy) ?? creator;

        return ok(c, {
          id: updated.id,
          appSlug: updated.appSlug,
          collection: updated.collection,
          data: updated.data,
          accessPolicy: updated.accessPolicy,
          createdBy: creator,
          updatedBy: updater,
          version: updated.version,
          createdAt: updated.createdAt.toISOString(),
          updatedAt: updated.updatedAt.toISOString(),
        });
      });
    },
  );

  // 9. 删除集合记录（仅创建者本人或 admin 可删）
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
      return scoped(c, appSlug, async (db) => {
        await db.transaction(async (tx) => {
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

          if (!existing) {
            throw new AppException("RESOURCE_NOT_FOUND", "目标集合记录不存在");
          }

          if (existing.createdBy !== user.id && user.role !== "admin") {
            throw new AppException("FORBIDDEN_ROLE", "仅记录创建者或平台管理员可删除该记录");
          }

          await tx.delete(schema.miniappRecords).where(eq(schema.miniappRecords.id, recordId));
        });
        return ok(c, { deleted: true as const });
      });
    },
  );

  return router;
}
