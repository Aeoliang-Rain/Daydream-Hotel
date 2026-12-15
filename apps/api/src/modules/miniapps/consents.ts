import {
  AppSlugSchema,
  ConsentDecisionSchema,
  ConsentScopeKindSchema,
  EgressMethodSchema,
  NetEndpointIdSchema,
  apiSuccessSchema,
  validateEgressOrigin,
} from "@daydream/contracts";
import { createRoute, z } from "@hono/zod-openapi";
import { and, asc, desc, eq, ne, notInArray } from "drizzle-orm";
import * as schema from "../../db/schema/index.js";
import { AppException, ok } from "../../lib/http.js";
import { createOpenApiRouter, openApiErrorResponses } from "../../lib/openapi.js";
import { formal } from "../../lib/scope.js";
import { requireAuthUser } from "../../middlewares/auth-guard.js";

const PolicyHashSchema = z.string().regex(/^[0-9a-fA-F]{64}$/, "policyHash 必须为 64 位十六进制");

const PolicySnapshotSchema = z
  .unknown()
  .refine((value) => value !== undefined, "policySnapshot 不能为空")
  .refine((value) => {
    try {
      const serialized = JSON.stringify(value ?? null);
      return serialized !== undefined && Buffer.byteLength(serialized, "utf8") <= 64 * 1024;
    } catch {
      return false;
    }
  }, "policySnapshot 超出 64KB 上限");

const ConsentUpsertRequestSchema = z
  .object({
    policyHash: PolicyHashSchema,
    policySnapshot: PolicySnapshotSchema,
    decision: ConsentDecisionSchema,
  })
  .strict();

const EgressOriginSchema = z
  .string()
  .min(1)
  .max(261)
  .superRefine((raw, ctx) => {
    try {
      validateEgressOrigin(raw);
    } catch {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "origin 必须为合法的 HTTPS 源",
      });
    }
  });

const EgressAuditCreateRequestSchema = z
  .object({
    endpointId: NetEndpointIdSchema,
    origin: EgressOriginSchema,
    method: EgressMethodSchema,
    statusCode: z.number().int().min(0).max(999).nullable().optional(),
    reqBytes: z.number().int().min(0).max(2147483647),
    resBytes: z.number().int().min(0).max(2147483647),
    durationMs: z.number().int().min(0).max(2147483647),
    outcome: z
      .string()
      .min(1)
      .max(32)
      .regex(/^[A-Za-z][A-Za-z0-9_.:-]{0,31}$/, "outcome 格式非法"),
  })
  .strict();

const ConsentDtoSchema = z.object({
  appSlug: AppSlugSchema,
  scope: ConsentScopeKindSchema,
  scopeKind: ConsentScopeKindSchema,
  decision: ConsentDecisionSchema,
  policyHash: z.string(),
  policySnapshot: z.unknown(),
  updatedAt: z.string().datetime(),
});

const EgressAuditDtoSchema = z.object({
  id: z.string().uuid(),
  appSlug: AppSlugSchema,
  endpointId: z.string(),
  origin: z.string(),
  method: z.string(),
  statusCode: z.number().int().nullable(),
  reqBytes: z.number().int().nonnegative(),
  resBytes: z.number().int().nonnegative(),
  durationMs: z.number().int().nonnegative(),
  outcome: z.string(),
  createdAt: z.string().datetime(),
});

type ConsentRow = typeof schema.miniappConsents.$inferSelect;
type EgressAuditRow = typeof schema.miniappEgressAudit.$inferSelect;

function toConsentDto(row: ConsentRow) {
  return {
    appSlug: row.appSlug,
    scope: row.scopeKind,
    scopeKind: row.scopeKind,
    decision: row.decision,
    policyHash: row.policyHash,
    policySnapshot: row.policySnapshot,
    updatedAt: row.updatedAt.toISOString(),
  };
}

function toEgressAuditDto(row: EgressAuditRow) {
  return {
    id: row.id,
    appSlug: row.appSlug,
    endpointId: row.endpointId,
    origin: row.origin,
    method: row.method,
    statusCode: row.statusCode,
    reqBytes: row.reqBytes,
    resBytes: row.resBytes,
    durationMs: row.durationMs,
    outcome: row.outcome,
    createdAt: row.createdAt.toISOString(),
  };
}

export function createMiniAppsConsentsModule() {
  const router = createOpenApiRouter();

  router.openapi(
    createRoute({
      method: "get",
      path: "/miniapps/consents",
      tags: ["MiniApps & JSONB Storage"],
      summary: "列出当前成员的全部小程序授权同意记录",
      responses: {
        200: {
          description: "同意记录列表",
          content: {
            "application/json": { schema: apiSuccessSchema(z.array(ConsentDtoSchema)) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const db = c.get("db");
      const rows = await db
        .select()
        .from(schema.miniappConsents)
        .where(eq(schema.miniappConsents.userId, user.id))
        .orderBy(asc(schema.miniappConsents.appSlug), asc(schema.miniappConsents.scopeKind));
      return ok(c, rows.map(toConsentDto));
    },
  );

  router.openapi(
    createRoute({
      method: "get",
      path: "/miniapps/{appSlug}/consents",
      tags: ["MiniApps & JSONB Storage"],
      summary: "列出当前成员对指定小程序的授权同意记录",
      request: {
        params: z.object({ appSlug: AppSlugSchema }),
      },
      responses: {
        200: {
          description: "同意记录列表",
          content: {
            "application/json": { schema: apiSuccessSchema(z.array(ConsentDtoSchema)) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug } = c.req.valid("param");
      formal(c, appSlug);
      const db = c.get("db");
      const rows = await db
        .select()
        .from(schema.miniappConsents)
        .where(
          and(
            eq(schema.miniappConsents.userId, user.id),
            eq(schema.miniappConsents.appSlug, appSlug),
          ),
        )
        .orderBy(asc(schema.miniappConsents.scopeKind));
      return ok(c, rows.map(toConsentDto));
    },
  );

  router.openapi(
    createRoute({
      method: "put",
      path: "/miniapps/{appSlug}/consents/{scopeKind}",
      tags: ["MiniApps & JSONB Storage"],
      summary: "写入或更新当前成员对指定小程序某类权限的授权同意状态",
      request: {
        params: z.object({
          appSlug: AppSlugSchema,
          scopeKind: ConsentScopeKindSchema,
        }),
        body: {
          required: true,
          content: {
            "application/json": { schema: ConsentUpsertRequestSchema },
          },
        },
      },
      responses: {
        200: {
          description: "更新后的授权同意记录",
          content: {
            "application/json": { schema: apiSuccessSchema(ConsentDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug, scopeKind } = c.req.valid("param");
      formal(c, appSlug);
      c.get("limits").consentWriteLimiter.consume(`${user.id}:${appSlug}`);
      const body = c.req.valid("json");
      const db = c.get("db");
      const now = new Date();
      const [row] = await db
        .insert(schema.miniappConsents)
        .values({
          userId: user.id,
          appSlug,
          scopeKind,
          policyHash: body.policyHash,
          policySnapshot: body.policySnapshot,
          decision: body.decision,
          updatedAt: now,
        })
        .onConflictDoUpdate({
          target: [
            schema.miniappConsents.userId,
            schema.miniappConsents.appSlug,
            schema.miniappConsents.scopeKind,
          ],
          set: {
            policyHash: body.policyHash,
            policySnapshot: body.policySnapshot,
            decision: body.decision,
            updatedAt: now,
          },
        })
        .returning();
      if (!row) throw new AppException("INTERNAL_ERROR", "保存授权同意记录失败");
      return ok(c, toConsentDto(row));
    },
  );

  router.openapi(
    createRoute({
      method: "get",
      path: "/miniapps/{appSlug}/egress-audit",
      tags: ["MiniApps & JSONB Storage"],
      summary: "读取当前成员对指定小程序的最近出口请求审计记录",
      request: {
        params: z.object({ appSlug: AppSlugSchema }),
      },
      responses: {
        200: {
          description: "出口审计记录列表",
          content: {
            "application/json": { schema: apiSuccessSchema(z.array(EgressAuditDtoSchema)) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug } = c.req.valid("param");
      formal(c, appSlug);
      const db = c.get("db");
      const rows = await db
        .select()
        .from(schema.miniappEgressAudit)
        .where(
          and(
            eq(schema.miniappEgressAudit.userId, user.id),
            eq(schema.miniappEgressAudit.appSlug, appSlug),
          ),
        )
        .orderBy(desc(schema.miniappEgressAudit.createdAt), desc(schema.miniappEgressAudit.id))
        .limit(50);
      return ok(c, rows.map(toEgressAuditDto));
    },
  );

  router.openapi(
    createRoute({
      method: "post",
      path: "/miniapps/{appSlug}/egress-audit",
      tags: ["MiniApps & JSONB Storage"],
      summary: "写入仅含元数据的小程序出口请求审计记录",
      request: {
        params: z.object({ appSlug: AppSlugSchema }),
        body: {
          required: true,
          content: {
            "application/json": { schema: EgressAuditCreateRequestSchema },
          },
        },
      },
      responses: {
        201: {
          description: "新建的出口审计记录",
          content: {
            "application/json": { schema: apiSuccessSchema(EgressAuditDtoSchema) },
          },
        },
        ...openApiErrorResponses,
      },
    }),
    async (c) => {
      const user = requireAuthUser(c);
      const { appSlug } = c.req.valid("param");
      formal(c, appSlug);
      c.get("limits").egressAuditLimiter.consume(`${user.id}:${appSlug}`);
      const body = c.req.valid("json");
      const db = c.get("db");
      const created = await db.transaction(async (tx) => {
        const [inserted] = await tx
          .insert(schema.miniappEgressAudit)
          .values({
            userId: user.id,
            appSlug,
            endpointId: body.endpointId,
            origin: body.origin,
            method: body.method,
            statusCode: body.statusCode ?? null,
            reqBytes: body.reqBytes,
            resBytes: body.resBytes,
            durationMs: body.durationMs,
            outcome: body.outcome,
          })
          .returning();
        if (!inserted) throw new AppException("INTERNAL_ERROR", "写入出口审计记录失败");
        const keepOthers = await tx
          .select({ id: schema.miniappEgressAudit.id })
          .from(schema.miniappEgressAudit)
          .where(
            and(
              eq(schema.miniappEgressAudit.userId, user.id),
              eq(schema.miniappEgressAudit.appSlug, appSlug),
              ne(schema.miniappEgressAudit.id, inserted.id),
            ),
          )
          .orderBy(desc(schema.miniappEgressAudit.createdAt), desc(schema.miniappEgressAudit.id))
          .limit(99);
        const keepIds = [inserted.id, ...keepOthers.map((item) => item.id)];
        await tx
          .delete(schema.miniappEgressAudit)
          .where(
            and(
              eq(schema.miniappEgressAudit.userId, user.id),
              eq(schema.miniappEgressAudit.appSlug, appSlug),
              notInArray(schema.miniappEgressAudit.id, keepIds),
            ),
          );
        return inserted;
      });
      return ok(c, toEgressAuditDto(created), 201);
    },
  );

  return router;
}
