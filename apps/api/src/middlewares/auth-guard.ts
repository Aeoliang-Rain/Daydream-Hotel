import { eq } from "drizzle-orm";
import { createMiddleware } from "hono/factory";
import * as schema from "../db/schema/index.js";
import { authHeaders, authResult, resolveAuthChannel } from "../lib/auth.js";
import { AppException, fail } from "../lib/http.js";
import type { ApiEnv, SessionUser } from "../types.js";
import { extractClientIp } from "./rate-limit.js";

/**
 * 成员制白名单检查：
 * - GET  /api/v1/health, /api/v1/meta/source, /api/v1/meta/source/archive
 * - POST /api/v1/auth/login
 * - POST /api/v1/auth/register-with-invite
 * - GET|POST /api/v1/auth/passkey/generate-authenticate-options（未登录挑战）
 * - POST /api/v1/auth/passkey/verify-authentication（未登录断言校验并建会话）
 * 其余所有 /api/*（含 Passkey 设备绑定、/api/docs、/api/openapi.json、/api/v1/files/:id）一律强制登录态！
 */
export function isPublicWhitelistedRoute(method: string, path: string): boolean {
  const upperMethod = method.toUpperCase();
  const normalizedPath = path.replace(/\/+$/, "") || "/";

  if (
    upperMethod === "GET" &&
    ["/api/v1/meta/source", "/api/v1/meta/source/archive"].includes(normalizedPath)
  )
    return true;
  if (upperMethod === "GET" && normalizedPath === "/api/v1/health") {
    return true;
  }
  if (upperMethod === "POST" && normalizedPath === "/api/v1/auth/login") {
    return true;
  }
  if (upperMethod === "POST" && normalizedPath === "/api/v1/auth/register-with-invite") {
    return true;
  }
  if (
    (upperMethod === "GET" || upperMethod === "POST") &&
    normalizedPath === "/api/v1/auth/passkey/generate-authenticate-options"
  ) {
    return true;
  }
  if (upperMethod === "POST" && normalizedPath === "/api/v1/auth/passkey/verify-authentication") {
    return true;
  }

  return false;
}

const UNSAFE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export const authGuardMiddleware = createMiddleware<ApiEnv>(async (c, next) => {
  const db = c.get("db");
  const config = c.get("config");
  const method = c.req.method.toUpperCase();
  const path = c.req.path;

  const authChannel = resolveAuthChannel(c);
  const origin = c.req.header("Origin");
  if (
    config.authChannelPolicy === "cookie_only" &&
    (c.req.header("Authorization") !== undefined ||
      c.req.header("X-Daydream-Passkey-Challenge") !== undefined ||
      (c.req.header("X-Daydream-Auth-Mode") ?? "cookie") !== "cookie")
  )
    return fail(c, "AUTH_REQUIRED", "仅接受 Cookie 会话");
  if (
    (UNSAFE_METHODS.has(method) ||
      (config.authChannelPolicy === "cookie_only" &&
        path.startsWith("/api/v1/auth/passkey/generate-"))) &&
    authChannel === "cookie" &&
    (!origin || origin === "null" || !config.trustedOrigins.has(origin))
  )
    return fail(c, "FORBIDDEN_ROLE", "请求来源无效");
  const ip = extractClientIp(c);
  const limits = c.get("limits");
  if (isPublicWhitelistedRoute(method, path) && path.startsWith("/api/v1/auth/"))
    limits.ipAuthBurstLimiter.consume(`ip:${ip}`);
  if (method === "POST" && path === "/api/v1/auth/register-with-invite")
    limits.inviteRegisterLimiter.consume(`invite:${ip}`);
  if (path.startsWith("/api/v1/auth/passkey/") && /\/(generate-|verify-)/.test(path))
    limits.passkeyAuthLimiter.consume(`pk:${ip}`);
  if (method === "POST" && path === "/api/v1/auth/logout") c.set("suppressBearerExport", true);
  const identity = await authResult(
    c,
    c.get("auth").api.getSession({ headers: authHeaders(c), returnHeaders: true }),
    "AUTH_REQUIRED",
    true,
  );
  const [member] = identity
    ? await db.select().from(schema.users).where(eq(schema.users.id, identity.user.id))
    : [];
  const currentUser = member?.isActive ? member : null;
  c.set("user", currentUser);
  c.set(
    "session",
    currentUser && identity
      ? { id: identity.session.id, expiresAt: identity.session.expiresAt, authChannel }
      : null,
  );

  if (isPublicWhitelistedRoute(method, path)) {
    return next();
  }

  if (!currentUser) {
    return fail(c, "AUTH_REQUIRED", "请先使用成员账号登录后再访问");
  }

  return next();
});

export function requireAuthUser(c: { get: (key: "user") => SessionUser | null }): SessionUser {
  const user = c.get("user");
  if (!user || !user.isActive) {
    throw new AppException("AUTH_REQUIRED", "请先使用成员账号登录后再访问");
  }
  return user;
}

export function requireAdminUser(c: { get: (key: "user") => SessionUser | null }): SessionUser {
  const user = requireAuthUser(c);
  if (user.role !== "admin") {
    throw new AppException("FORBIDDEN_ROLE", "该操作仅限平台管理员可执行");
  }
  return user;
}
