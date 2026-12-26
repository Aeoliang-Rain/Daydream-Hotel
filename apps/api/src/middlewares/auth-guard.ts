import { and, eq, gt, sql } from "drizzle-orm";
import { getCookie } from "hono/cookie";
import { createMiddleware } from "hono/factory";
import { sessions, users } from "../db/schema/index.js";
import { digest, mac, matches, nativeMarker, renew, sessionCookie } from "../lib/auth.js";
import { AppException, fail } from "../lib/http.js";
import type { ApiEnv, SessionUser } from "../types.js";
import { extractClientIp } from "./rate-limit.js";

const SESSION_RENEW_INTERVAL_SQL = sql`interval '15 minutes'`;

export function isPublicWhitelistedRoute(method: string, path: string) {
  return (
    (method === "GET" &&
      [
        "/api/v1/health",
        "/api/v1/meta/source",
        "/api/v1/meta/source/archive",
        "/api/v1/auth/instance",
        "/api/v1/auth/oidc/login",
        "/api/v1/auth/oidc/callback",
      ].includes(path)) ||
    (method === "POST" &&
      (path === "/api/v1/auth/native/session" || path === "/api/v1/auth/invite-registration"))
  );
}

export const authGuardMiddleware = createMiddleware<ApiEnv>(async (c, next) => {
  const { path, method } = c.req;
  const config = c.get("config");
  const h = c.req.raw.headers;
  if (
    config.singleOriginNative &&
    (path === "/api/v1/auth/oidc/login" || path === "/api/v1/auth/oidc/callback")
  )
    return fail(c, "FORBIDDEN_ROLE", "当前部署模式不支持浏览器会话");
  if (isPublicWhitelistedRoute(method, path)) {
    if (path.startsWith("/api/v1/auth/"))
      c.get("limits").ipAuthBurstLimiter.consume(extractClientIp(c));
    else if (path === "/api/v1/meta/source" || path === "/api/v1/meta/source/archive")
      c.get("routeLimits").sourceMetaLimiter.consume(extractClientIp(c));
    return next();
  }
  const native = h.has("authorization") || h.has("x-daydream-client");
  if (config.singleOriginNative && !native)
    return fail(c, "AUTH_REQUIRED", "当前部署模式仅支持原生会话");
  const token = native
    ? nativeMarker(h) && /^Bearer ([\w-]{43})$/.exec(h.get("authorization") ?? "")?.[1]
    : getCookie(c, sessionCookie);
  if (!token) return fail(c, "AUTH_REQUIRED", "请先登录");
  if (
    !native &&
    !["HEAD", "GET"].includes(method) &&
    (h.get("origin") !== config.platformOrigin ||
      !matches(mac(config.authSecret, `csrf:${token}`), h.get("x-daydream-csrf") ?? ""))
  )
    return fail(c, "FORBIDDEN_ROLE", "请求来源或安全校验失败");

  const channel = native ? "native_rust" : "web_cookie";
  const db = c.get("db");
  const [row] = await db
    .select({
      user: users,
      session: sessions,
      needsRenew: sql<boolean>`${sessions.updatedAt} < clock_timestamp() - ${SESSION_RENEW_INTERVAL_SQL}`,
    })
    .from(users)
    .innerJoin(sessions, eq(users.id, sessions.userId))
    .where(
      and(
        eq(users.instanceId, config.instanceId),
        eq(users.oidcIssuer, config.oidcIssuerUrl),
        eq(users.status, "active"),
        eq(sessions.tokenDigest, digest(token)),
        eq(sessions.channel, channel),
        eq(sessions.sessionEpoch, users.authzRevocationEpoch),
        gt(sessions.expiresAt, sql`clock_timestamp()`),
        gt(sessions.absoluteExpiresAt, sql`clock_timestamp()`),
      ),
    )
    .limit(1);

  if (!row) return fail(c, "AUTH_REQUIRED", "会话已失效");

  let activeSession = row.session;
  if (row.needsRenew && path !== "/api/v1/auth/logout") {
    const [updated] = await db
      .update(sessions)
      .set({
        expiresAt: sql`least(absolute_expires_at,clock_timestamp()+interval '168 hours')`,
        updatedAt: sql`clock_timestamp()`,
      })
      .where(
        and(
          eq(sessions.id, row.session.id),
          gt(sessions.expiresAt, sql`clock_timestamp()`),
          gt(sessions.absoluteExpiresAt, sql`clock_timestamp()`),
        ),
      )
      .returning();
    if (!updated) return fail(c, "AUTH_REQUIRED", "会话已失效");
    activeSession = updated;
  }

  c.set("user", row.user);
  c.set("session", activeSession);
  if (!native && path !== "/api/v1/auth/logout") renew(c, token, activeSession.expiresAt);
  return next();
});

export function requireAuthUser(c: { get: (key: "user") => SessionUser | null }) {
  const user = c.get("user");
  if (!user || user.status !== "active") throw new AppException("AUTH_REQUIRED", "请先登录");
  return user;
}

export function requireAdminUser(c: { get: (key: "user") => SessionUser | null }) {
  const user = requireAuthUser(c);
  if (user.role !== "admin") throw new AppException("FORBIDDEN_ROLE", "需要管理员权限");
  return user;
}
