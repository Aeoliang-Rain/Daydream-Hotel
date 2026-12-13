import { randomUUID } from "node:crypto";
import { createRoute, z } from "@hono/zod-openapi";
import { apiReference } from "@scalar/hono-api-reference";
import { cors } from "hono/cors";
import { HTTPException } from "hono/http-exception";
import type { AppConfig } from "./config.js";
import type { AppDatabase } from "./db/index.js";
import { createAuth } from "./lib/auth.js";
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
import { createFilesModule } from "./modules/files/index.js";
import { createMiniAppsModule } from "./modules/miniapps/index.js";
import { createPluginsModule } from "./modules/plugins.js";
import { createSandboxModule } from "./modules/sandbox.js";
import { createSocialModule } from "./modules/social/index.js";
import { registerSource } from "./source.js";

export interface CreateAppOptions {
  db: AppDatabase;
  config: AppConfig;
}

export function createApp({ db, config }: CreateAppOptions) {
  const auth = createAuth(db, config);
  const app = createOpenApiRouter();

  const limits = createLimiters();
  // 注入上下文依赖
  app.use("*", async (c, next) => {
    c.set("limits", limits);
    c.set("db", db);
    c.set("auth", auth);
    c.set("config", config);
    await next();
  });

  app.use(
    "/api/*",
    authHeaderFinalizerMiddleware,
    internalProxyGuardMiddleware,
    bodyLimitMiddleware,
  );
  // 严格限定可信源的 CORS（供 Capacitor / Tauri 原生壳或开发端口携带凭证访问）
  app.use(
    "/api/*",
    cors({
      origin: (origin) => {
        if (!origin) return config.appOrigin;
        if (origin === "null") return null;
        return config.trustedOrigins.has(origin) ? origin : null;
      },
      credentials: config.authChannelPolicy === "dual",
      exposeHeaders:
        config.authChannelPolicy === "cookie_only"
          ? []
          : [
              "X-Daydream-Session-Token",
              "X-Daydream-Passkey-Challenge",
              "X-Daydream-File",
              "Retry-After",
            ],
      allowHeaders: [
        "Content-Type",
        "Authorization",
        "X-Daydream-Caller-Scope",
        "X-Daydream-Sandbox-Gen",
        "X-Daydream-Auth-Mode",
        "X-Daydream-Passkey-Challenge",
      ],
      allowMethods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    }),
  );

  // 全局成员登录守卫（默认拒绝，仅放行健康检查、登录、邀请注册与 Passkey 登录挑战）
  app.use(
    "/api/*",
    async (c, next) => {
      c.header("Cache-Control", "private, no-store");
      c.header("Referrer-Policy", "no-referrer");
      await next();
    },
    authGuardMiddleware,
  );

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

  v1.route("/", createAuthModule());
  v1.route("/", createMiniAppsModule());
  v1.route("/", createFilesModule());
  v1.route("/", createSocialModule());
  v1.route("/", createSandboxModule());
  v1.route("/", createPluginsModule(config));

  app.route("/api/v1", v1);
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
