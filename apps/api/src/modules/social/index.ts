import {
  ActivityEventDtoSchema,
  AnnounceFeedRequestSchema,
  AppSlugSchema,
  CommentDtoSchema,
  CreateCommentRequestSchema,
  FeedQuerySchema,
  type ReactionCounts,
  ReactionSummaryDtoSchema,
  ReactionToggleRequestSchema,
  SocialSummaryDtoSchema,
  TargetKeySchema,
  apiPaginatedSuccessSchema,
  apiSuccessSchema,
} from "@daydream/contracts";
import { createRoute, z } from "@hono/zod-openapi";
import { and, asc, count, desc, eq, inArray, isNull, or, sql } from "drizzle-orm";
import type { AppDatabase } from "../../db/index.js";
import * as schema from "../../db/schema/index.js";
import {
  AppException,
  decodeKeysetCursor,
  encodeKeysetCursor,
  ok,
  okPaginated,
} from "../../lib/http.js";
import { createOpenApiRouter, openApiErrorResponses } from "../../lib/openapi.js";
import { denyScope, formal, lockScope, scoped } from "../../lib/scope.js";
import { requireAuthUser } from "../../middlewares/auth-guard.js";

function avatarUrlFromFileId(fileId: string | null | undefined): string | null {
  return fileId ? `/api/v1/files/${fileId}` : null;
}

async function queryReactionSummary(
  db: AppDatabase,
  appSlug: string,
  targetKey: string,
  viewerId: string,
) {
  const agg = await db
    .select({
      reactionType: schema.miniappReactions.reactionType,
      total: count(),
    })
    .from(schema.miniappReactions)
    .where(
      and(
        eq(schema.miniappReactions.appSlug, appSlug),
        eq(schema.miniappReactions.targetKey, targetKey),
      ),
    )
    .groupBy(schema.miniappReactions.reactionType);

  const viewerRows = await db
    .select({ reactionType: schema.miniappReactions.reactionType })
    .from(schema.miniappReactions)
    .where(
      and(
        eq(schema.miniappReactions.appSlug, appSlug),
        eq(schema.miniappReactions.targetKey, targetKey),
        eq(schema.miniappReactions.userId, viewerId),
      ),
    );

  const counts: ReactionCounts = {
    flame: 0,
    sparkles: 0,
    thumb_up: 0,
    heart: 0,
  };
  for (const r of agg) {
    counts[r.reactionType] = Number(r.total);
  }

  return {
    counts,
    viewerReacted: viewerRows.map((r) => r.reactionType),
  };
}

export function createSocialModule() {
  const router = createOpenApiRouter();

  // 1. 获取小程序互动详情（胶囊抽屉数据源）
  router.openapi(
    createRoute({
      method: "get",
      path: "/social/apps/{appSlug}/summary",
      tags: ["Social & Activity Feed"],
      summary: "获取指定小程序（或子记录 targetKey）的纯 SVG 表态计数与未删除评论列表",
      request: {
        params: z.object({ appSlug: AppSlugSchema }),
        query: z.object({ targetKey: TargetKeySchema.default("root") }),
      },
      responses: {
        200: {
          description: "社交互动摘要",
          content: {
            "application/json": { schema: apiSuccessSchema(SocialSummaryDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug } = c.req.valid("param");
      return scoped(c, appSlug, async (db) => {
        const { targetKey } = c.req.valid("query");

        const reactions = await queryReactionSummary(db, appSlug, targetKey, user.id);

        const commentRows = await db
          .select({
            id: schema.miniappComments.id,
            content: schema.miniappComments.content,
            createdAt: schema.miniappComments.createdAt,
            authorId: schema.users.id,
            authorName: schema.users.displayName,
            validAvatarId: schema.files.id,
          })
          .from(schema.miniappComments)
          .innerJoin(schema.users, eq(schema.miniappComments.authorId, schema.users.id))
          .leftJoin(schema.files, eq(schema.users.avatarFileId, schema.files.id))
          .where(
            and(
              eq(schema.miniappComments.appSlug, appSlug),
              eq(schema.miniappComments.targetKey, targetKey),
              isNull(schema.miniappComments.deletedAt),
            ),
          )
          .orderBy(asc(schema.miniappComments.createdAt), asc(schema.miniappComments.id));

        return ok(c, {
          appSlug,
          targetKey,
          reactions,
          comments: commentRows.map((r) => ({
            id: r.id,
            content: r.content,
            author: {
              id: r.authorId,
              displayName: r.authorName,
              avatarUrl: avatarUrlFromFileId(r.validAvatarId),
            },
            createdAt: r.createdAt.toISOString(),
            canDelete: r.authorId === user.id || user.role === "admin",
          })),
        });
      });
    },
  );

  // 2. 切换纯 SVG 互动表态（严格校验 4 项枚举，拒绝任何 Emoji 字符）
  router.openapi(
    createRoute({
      method: "post",
      path: "/social/apps/{appSlug}/reactions/toggle",
      tags: ["Social & Activity Feed"],
      summary: "切换当前成员对小程序或子记录的纯 SVG 表态（flame | sparkles | thumb_up | heart）",
      request: {
        params: z.object({ appSlug: AppSlugSchema }),
        body: {
          required: true,
          content: {
            "application/json": { schema: ReactionToggleRequestSchema },
          },
        },
      },
      responses: {
        200: {
          description: "最新表态计数与当前用户激活列表",
          content: {
            "application/json": { schema: apiSuccessSchema(ReactionSummaryDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug } = c.req.valid("param");
      return scoped(c, appSlug, async (db) => {
        const { targetKey, reactionType } = c.req.valid("json");

        await db.transaction(async (tx) => {
          const deleted = await tx
            .delete(schema.miniappReactions)
            .where(
              and(
                eq(schema.miniappReactions.appSlug, appSlug),
                eq(schema.miniappReactions.targetKey, targetKey),
                eq(schema.miniappReactions.userId, user.id),
                eq(schema.miniappReactions.reactionType, reactionType),
              ),
            )
            .returning({ id: schema.miniappReactions.id });

          if (deleted.length === 0) {
            await tx
              .insert(schema.miniappReactions)
              .values({
                appSlug,
                targetKey,
                userId: user.id,
                reactionType,
              })
              .onConflictDoNothing();
          }
        });

        const summary = await queryReactionSummary(db, appSlug, targetKey, user.id);
        return ok(c, summary);
      });
    },
  );

  // 3. 发表评论（targetKey === 'root' 时在同一事务内写入关联 commentId 的 activity_events 动态）
  router.openapi(
    createRoute({
      method: "post",
      path: "/social/apps/{appSlug}/comments",
      tags: ["Social & Activity Feed"],
      summary: "发表小程序或子记录评论（根评论自动联动生成大堂动态）",
      request: {
        params: z.object({ appSlug: AppSlugSchema }),
        body: {
          required: true,
          content: {
            "application/json": { schema: CreateCommentRequestSchema },
          },
        },
      },
      responses: {
        201: {
          description: "新建的评论详情",
          content: {
            "application/json": { schema: apiSuccessSchema(CommentDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug } = c.req.valid("param");
      return scoped(c, appSlug, async (db) => {
        const { targetKey, content } = c.req.valid("json");

        const created = await db.transaction(async (tx) => {
          const [inserted] = await tx
            .insert(schema.miniappComments)
            .values({
              appSlug,
              targetKey,
              authorId: user.id,
              content,
            })
            .returning();

          if (!inserted) {
            throw new AppException("INTERNAL_ERROR", "写入评论失败");
          }

          if (!appSlug.startsWith("sbx-") && targetKey === "root") {
            await tx.insert(schema.activityEvents).values({
              actorId: user.id,
              appSlug,
              eventType: "comment_posted",
              summary: content.slice(0, 280),
              commentId: inserted.id,
            });
          }

          return inserted;
        });

        const [validAvatar] = user.avatarFileId
          ? await db
              .select({ id: schema.files.id })
              .from(schema.files)
              .where(eq(schema.files.id, user.avatarFileId))
              .limit(1)
          : [];

        return ok(
          c,
          {
            id: created.id,
            content: created.content,
            author: {
              id: user.id,
              displayName: user.displayName,
              avatarUrl: avatarUrlFromFileId(validAvatar?.id),
            },
            createdAt: created.createdAt.toISOString(),
            canDelete: true,
          },
          201,
        );
      });
    },
  );

  // 4. 软删除评论（同一事务内同步软删除关联的大堂动态，使抽屉、计数、动态流三处一致回落）
  router.openapi(
    createRoute({
      method: "delete",
      path: "/social/comments/{commentId}",
      tags: ["Social & Activity Feed"],
      summary: "软删除评论并同步撤下关联的大堂评论动态（作者本人或 admin 可执行）",
      request: {
        params: z.object({ commentId: z.string().uuid() }),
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
      const db = c.get("db");
      const { commentId } = c.req.valid("param");

      const [existing] = await db
        .select()
        .from(schema.miniappComments)
        .where(
          and(eq(schema.miniappComments.id, commentId), isNull(schema.miniappComments.deletedAt)),
        )
        .limit(1);

      if (!existing) {
        throw new AppException("RESOURCE_NOT_FOUND", "目标评论不存在或已被删除");
      }

      if (existing.authorId !== user.id && user.role !== "admin") {
        throw new AppException("FORBIDDEN_ROLE", "仅评论作者本人或管理员可删除该评论");
      }

      const now = new Date();
      await db.transaction(async (tx) => {
        await lockScope(c, tx, existing.appSlug);
        const [locked] = await tx
          .select()
          .from(schema.miniappComments)
          .where(
            and(eq(schema.miniappComments.id, commentId), isNull(schema.miniappComments.deletedAt)),
          )
          .for("update");
        if (!locked) throw new AppException("RESOURCE_NOT_FOUND", "评论已删除");
        if (locked.appSlug !== existing.appSlug || locked.authorId !== existing.authorId)
          denyScope();
        await tx
          .update(schema.miniappComments)
          .set({ deletedAt: now })
          .where(eq(schema.miniappComments.id, commentId));

        await tx
          .update(schema.activityEvents)
          .set({ deletedAt: now })
          .where(eq(schema.activityEvents.commentId, commentId));
      });

      return ok(c, { deleted: true as const });
    },
  );

  // 5. 大堂共创动态时间线（无损微秒游标分页，过滤已软删除动态）
  router.openapi(
    createRoute({
      method: "get",
      path: "/social/feed",
      tags: ["Social & Activity Feed"],
      summary: "分页读取大堂成员共创动态流",
      request: {
        query: FeedQuerySchema,
      },
      responses: {
        200: {
          description: "动态时间线",
          content: {
            "application/json": {
              schema: apiPaginatedSuccessSchema(ActivityEventDtoSchema),
            },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      requireAuthUser(c);
      const db = c.get("db");
      const query = c.req.valid("query");

      const conditions = [
        isNull(schema.activityEvents.deletedAt),
        sql`${schema.activityEvents.appSlug} not like 'sbx-%'`,
      ];
      if (query.cursor) {
        const decoded = decodeKeysetCursor(query.cursor);
        conditions.push(
          or(
            sql`${schema.activityEvents.createdAt} < ${decoded.timestampIso}::timestamptz`,
            and(
              sql`${schema.activityEvents.createdAt} = ${decoded.timestampIso}::timestamptz`,
              sql`${schema.activityEvents.id} < ${decoded.id}::uuid`,
            ),
          )!,
        );
      }

      const fetched = await db
        .select({
          event: schema.activityEvents,
          pgMicroIso: sql<string>`to_char(${schema.activityEvents.createdAt} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`,
        })
        .from(schema.activityEvents)
        .where(and(...conditions))
        .orderBy(desc(schema.activityEvents.createdAt), desc(schema.activityEvents.id))
        .limit(query.limit + 1);

      const hasMore = fetched.length > query.limit;
      const pageRows = hasMore ? fetched.slice(0, query.limit) : fetched;

      const actorIds = Array.from(new Set(pageRows.map((r) => r.event.actorId)));
      const actorMap = new Map<
        string,
        { id: string; displayName: string; avatarUrl: string | null }
      >();
      if (actorIds.length > 0) {
        const actors = await db
          .select({
            id: schema.users.id,
            displayName: schema.users.displayName,
            validAvatarId: schema.files.id,
          })
          .from(schema.users)
          .leftJoin(schema.files, eq(schema.users.avatarFileId, schema.files.id))
          .where(inArray(schema.users.id, actorIds));

        for (const a of actors) {
          actorMap.set(a.id, {
            id: a.id,
            displayName: a.displayName,
            avatarUrl: avatarUrlFromFileId(a.validAvatarId),
          });
        }
      }

      const lastRow = pageRows[pageRows.length - 1];
      const nextCursor =
        hasMore && lastRow ? encodeKeysetCursor(lastRow.pgMicroIso, lastRow.event.id) : null;

      return okPaginated(
        c,
        pageRows.map((r) => ({
          id: r.event.id,
          actor: actorMap.get(r.event.actorId) ?? {
            id: r.event.actorId,
            displayName: "未知成员",
            avatarUrl: null,
          },
          appSlug: r.event.appSlug,
          eventType: r.event.eventType,
          summary: r.event.summary,
          payload: r.event.payload ?? null,
          createdAt: r.event.createdAt.toISOString(),
        })),
        { nextCursor, hasMore },
      );
    },
  );

  // 6. 主动推送里程碑或小程序上新/更新动态至大堂
  router.openapi(
    createRoute({
      method: "post",
      path: "/social/feed/announce",
      tags: ["Social & Activity Feed"],
      summary: "向灵感大堂动态流主动推送小程序里程碑或更新广播",
      request: {
        body: {
          required: true,
          content: {
            "application/json": { schema: AnnounceFeedRequestSchema },
          },
        },
      },
      responses: {
        201: {
          description: "新建的动态事件",
          content: {
            "application/json": { schema: apiSuccessSchema(ActivityEventDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const db = c.get("db");
      const body = c.req.valid("json");

      formal(c, body.appSlug);
      const [created] = await db
        .insert(schema.activityEvents)
        .values({
          actorId: user.id,
          appSlug: body.appSlug,
          eventType: body.eventType,
          summary: body.summary,
          payload: body.payload ?? null,
        })
        .returning();

      if (!created) {
        throw new AppException("INTERNAL_ERROR", "发布大堂动态失败");
      }

      const [validAvatar] = user.avatarFileId
        ? await db
            .select({ id: schema.files.id })
            .from(schema.files)
            .where(eq(schema.files.id, user.avatarFileId))
            .limit(1)
        : [];

      return ok(
        c,
        {
          id: created.id,
          actor: {
            id: user.id,
            displayName: user.displayName,
            avatarUrl: avatarUrlFromFileId(validAvatar?.id),
          },
          appSlug: created.appSlug,
          eventType: created.eventType,
          summary: created.summary,
          payload: created.payload ?? null,
          createdAt: created.createdAt.toISOString(),
        },
        201,
      );
    },
  );

  return router;
}
