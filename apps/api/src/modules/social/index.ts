import {
  ActivityEventDtoSchema,
  AnnounceFeedRequestSchema,
  FeedQuerySchema,
  apiPaginatedSuccessSchema,
  apiSuccessSchema,
} from "@daydream/contracts";
import { createRoute } from "@hono/zod-openapi";
import { and, desc, eq, inArray, isNull, or, sql } from "drizzle-orm";
import * as schema from "../../db/schema/index.js";
import {
  AppException,
  decodeKeysetCursor,
  encodeKeysetCursor,
  ok,
  okPaginated,
} from "../../lib/http.js";
import { createOpenApiRouter, openApiErrorResponses } from "../../lib/openapi.js";
import { assertRegisteredAppSlug, formal } from "../../lib/scope.js";
import { requireAuthUser } from "../../middlewares/auth-guard.js";

function avatarUrlFromFileId(fileId: string | null | undefined): string | null {
  return fileId ? `/api/v1/files/${fileId}` : null;
}

export function createSocialModule() {
  const router = createOpenApiRouter();

  for (const path of ["/social/apps/*", "/social/comments/*"])
    router.all(path, (c) =>
      c.json(
        { ok: false, error: { code: "DEPRECATED_COMMENT_DRAWER", message: "评论功能已退役" } },
        410,
      ),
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
      await assertRegisteredAppSlug(c, db, body.appSlug, { allowShell: false });
      const payloadBytes = Buffer.byteLength(JSON.stringify(body.payload ?? null), "utf8");
      if (payloadBytes > 8192) {
        throw new AppException("PAYLOAD_TOO_LARGE", "动态 payload 超出 8KB 上限", {
          sizeBytes: payloadBytes,
          maxBytes: 8192,
        });
      }
      c.get("limits").socialAnnounceLimiter.consume(user.id);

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
