import { randomUUID } from "node:crypto";
import { createRoute, z } from "@hono/zod-openapi";
import { apiReference } from "@scalar/hono-api-reference";

import type { AppMaintainerResolver, ErrorCode } from "@daydream/contracts";
import { HTTPException } from "hono/http-exception";
import type { AppConfig } from "./config.js";
import type { AppDatabase } from "./db/index.js";
import { AppException, fail } from "./lib/http.js";
import { createOpenApiRouter } from "./lib/openapi.js";
import { authGuardMiddleware } from "./middlewares/auth-guard.js";
import {
  authHeaderFinalizerMiddleware,
  bodyLimitMiddleware,
  internalProxyGuardMiddleware,
} from "./middlewares/boundary.js";
import { createLimiters } from "./middlewares/rate-limit.js";
import { createAuthModule } from "./modules/auth/index.js";
import { catalogRoutes, internalDraft } from "./modules/catalog/index.js";
import { mountChat } from "./modules/chat/index.js";
import { createFilesModule } from "./modules/files/index.js";
import { forgeRoutes } from "./modules/forgejo/access.js";
import type { startForge } from "./modules/forgejo/index.js";
import { createMiniAppsConsentsModule } from "./modules/miniapps/consents.js";
import { createMiniAppsModule } from "./modules/miniapps/index.js";
import { createOidcModule } from "./modules/oidc/index.js";
import { Revocations } from "./modules/oidc/revocation.js";
import { StorageQuota } from "./modules/quota/index.js";
import { createSandboxModule } from "./modules/sandbox.js";
import { createSnapshotsModule } from "./modules/snapshots/index.js";
import { createSocialModule } from "./modules/social/index.js";
import { registerSource } from "./source.js";

export interface CreateAppOptions {
  db: AppDatabase;
  config: AppConfig;
  forge?: Awaited<ReturnType<typeof startForge>>;
  revocations?: Revocations;
  quota?: StorageQuota;
  maintainers?: AppMaintainerResolver;
}

export function createApp({
  db,
  config,
  revocations = new Revocations(db, config),
  quota = new StorageQuota(db, config.uploadDir, config.instanceTimezone),
  maintainers,
  forge,
}: CreateAppOptions) {
  const app = createOpenApiRouter();

  const limits = createLimiters();
  // 注入上下文依赖
  app.use("*", async (c, next) => {
    c.set("limits", limits);
    c.set("db", db);
    c.set("quota", quota);
    c.set("config", config);
    await next();
  });

  if (forge)
    app.post("/api/v1/internal/catalog/provenance-drafts", (c) =>
      forge.internal(c.req.raw) ? internalDraft(forge.coordinator, c.req.raw) : c.body(null, 403),
    );
  app.use(
    "/api/*",
    authHeaderFinalizerMiddleware,
    internalProxyGuardMiddleware,
    bodyLimitMiddleware,
  );
  if (forge) {
    app.all("/internal/git/*", async (c) => {
      if (!forge.internal(c.req.raw)) return c.body(null, 403);
      const url = new URL(c.req.url);
      url.pathname = url.pathname.slice("/internal/git".length);
      return forge.gateway.handle(new Request(url, c.req.raw));
    });
    app.post("/internal/pre-receive", async (c) => {
      if (!forge.internal(c.req.raw)) return c.body(null, 403);
      const { ticket, repoId, refs } = z
        .object({ ticket: z.string(), repoId: z.string(), refs: z.array(z.string()).min(1) })
        .strict()
        .parse(await c.req.json());
      await forge.gateway.preReceive(ticket, repoId, refs);
      return c.body(null, 204);
    });
  }
  app.use("/api/*", authGuardMiddleware);
  // 公开最小化健康探针（不暴露版本号与内部拓扑）
  const v1 = createOpenApiRouter();
  v1.openapi(
    createRoute({
      method: "get",
      path: "/health",
      tags: ["System"],
      summary: "容器最小化存活探针（公开白名单）",
      responses: {
        200: {
          description: "服务运行正常",
          content: {
            "application/json": {
              schema: z.object({ status: z.literal("ok") }),
            },
          },
        },
      },
    }),
    (c) => c.json({ status: "ok" as const }, 200),
  );

  v1.route("/", createAuthModule(revocations));
  v1.route("/", createOidcModule({ catalogPin: forge?.coordinator.signer.pin }));
  v1.route("/", createSnapshotsModule(maintainers));
  v1.route("/", createMiniAppsModule());
  v1.route("/", createMiniAppsConsentsModule());
  v1.route("/", createFilesModule());
  v1.route("/", createSocialModule());
  v1.route("/chat", mountChat(db, config, config.chat));
  v1.route("/", createSandboxModule());
  if (forge) {
    v1.route("/", forgeRoutes(db, forge.client, forge.allocate));
    v1.route("/", catalogRoutes(forge.coordinator, forge.sources));
  } else {
    v1.all("/forgejo/*", (c) =>
      c.json(
        {
          ok: false as const,
          error: {
            code: "FORGE_DISABLED" as ErrorCode,
            message: "当前实例未启用代码托管服务",
          },
        },
        503,
      ),
    );
  }

  app.route("/api/v1", v1);
  app.all("/_share-target", (c) => c.body(null, 405));
  registerSource(app);

  // OpenAPI 3.1 JSON 契约导出（受 auth-guard 会话保护）
  if (config.enableApiDocs) {
    app.doc31("/api/openapi.json", {
      openapi: "3.1.0",
      info: {
        title: "Daydream Hotel Platform API",
        version: "1.0.0",
        description:
          "Daydream Hotel 可自托管的跨平台创意小程序平台服务端契约（成员鉴权 · PostgreSQL 17 JSONB 通用存储 · 受控文件托管 · 纯 SVG 社交互动底座）",
      },
    });

    // Scalar 在线可视化调试文档（受 auth-guard 会话保护）
    app.get(
      "/api/docs",
      apiReference({
        pageTitle: "Daydream Hotel API Reference",
        url: "/api/openapi.json",
      }),
    );
  }
  // 统一未找到路由处理
  app.notFound((c) =>
    fail(c, "RESOURCE_NOT_FOUND", `接口路径不存在：${c.req.method} ${c.req.path}`),
  );

  // 全局结构化异常拦截与 500 脱敏
  app.onError((err, c) => {
    if (err instanceof AppException) {
      if (err.code === "RATE_LIMITED")
        c.header("Retry-After", String(err.details?.retryAfterSeconds ?? 1));
      if (
        ["FORGE_UNAVAILABLE", "REPO_ALREADY_EXISTS", "FORGE_DISABLED"].includes(err.code as string)
      )
        return c.json(
          {
            ok: false as const,
            error: { code: err.code as ErrorCode, message: err.message },
          },
          err.status,
        );
      return fail(c, err.code, err.message, err.details, err.status);
    }
    if (err instanceof HTTPException && err.status === 400)
      return fail(c, "VALIDATION_FAILED", "请求正文格式无效");
    const requestId = randomUUID();
    console.error(`[API_ERROR][requestId=${requestId}]`);
    return fail(c, "INTERNAL_ERROR", "服务端内部处理异常，请稍后重试", { requestId }, 500);
  });

  return app;
}
