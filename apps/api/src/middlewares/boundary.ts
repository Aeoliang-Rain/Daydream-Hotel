import { timingSafeEqual } from "node:crypto";
import { and, eq, gt } from "drizzle-orm";
import { createMiddleware } from "hono/factory";
import { sessions } from "../db/schema/index.js";
import { clearCeremony } from "../lib/auth.js";
import { challengeRoute, resolveAuthChannel } from "../lib/auth.js";
import { AppException, fail } from "../lib/http.js";
import type { ApiEnv } from "../types.js";
import { peer } from "./rate-limit.js";

export const authHeaderFinalizerMiddleware = createMiddleware<ApiEnv>(async (c, next) => {
  await next();
  const h = c.res.headers;
  h.set("Cache-Control", "private, no-store");
  h.set("X-Content-Type-Options", "nosniff");
  if (c.get("config").authChannelPolicy === "cookie_only") {
    h.delete("Access-Control-Expose-Headers");
    h.delete("X-Session-Token");
  }
  h.delete("X-Daydream-Session-Token");
  h.delete("X-Daydream-Passkey-Challenge");
  if (resolveAuthChannel(c) === "cookie") {
    const logout =
      c.req.method === "POST" && c.req.path.replace(/\/+$/, "") === "/api/v1/auth/logout";
    const verify =
      c.req.method === "POST" &&
      /^\/api\/v1\/auth\/passkey\/verify-(registration|authentication)\/?$/.test(c.req.path);
    if ((logout || verify) && c.get("config").trustedOrigins.has(c.req.header("origin") ?? ""))
      clearCeremony(c);
    const pending = c.get("pendingCookie");
    const identity = c.get("session");
    if (
      !logout &&
      identity &&
      pending &&
      c.res.ok &&
      !h.getSetCookie().some((v) => /^(?:__Host-)?dh_session=/.test(v))
    ) {
      const [live] = await c
        .get("db")
        .select({ id: sessions.id })
        .from(sessions)
        .where(and(eq(sessions.id, identity.id), gt(sessions.expiresAt, new Date())));
      if (live) h.append("Set-Cookie", pending);
    }
    return;
  }
  h.delete("Set-Cookie");
  const origin = c.req.header("origin");
  if (
    !c.res.ok ||
    c.get("suppressBearerExport") ||
    (origin !== undefined && !c.get("config").trustedOrigins.has(origin))
  )
    return;
  const session = c.get("pendingExplicitSessionToken") ?? c.get("pendingRenewedSessionToken");
  const challenge = c.get("pendingPasskeyChallengeValue");
  if (session) h.set("X-Daydream-Session-Token", session);
  if (challenge && challengeRoute(c)) h.set("X-Daydream-Passkey-Challenge", challenge);
});

export const internalProxyGuardMiddleware = createMiddleware<ApiEnv>(async (c, next) => {
  const key = c.get("config").internalProxySecret;
  const input = c.req.header("x-internal-proxy-secret");
  if (input !== undefined) {
    if (
      !key ||
      Buffer.byteLength(key) !== Buffer.byteLength(input) ||
      !timingSafeEqual(Buffer.from(key), Buffer.from(input))
    )
      return fail(c, "FORBIDDEN_ROLE", "拒绝非受信代理");
    c.set("proxyVerified", true);
  } else if (key) {
    const probe =
      c.req.method === "GET" &&
      c.req.path === "/api/v1/health" &&
      new URL(c.req.url).pathname === "/api/v1/health" &&
      ["127.0.0.1", "::1", "::ffff:127.0.0.1"].includes(peer(c) ?? "") &&
      ![
        "x-forwarded-for",
        "x-forwarded-proto",
        "x-forwarded-host",
        "x-real-ip",
        "via",
        "forwarded",
      ].some((h) => c.req.raw.headers.has(h));
    if (!probe) return fail(c, "FORBIDDEN_ROLE", "拒绝非受信代理");
  }
  await next();
});

export function transportLimit(method: string, path: string) {
  if (method === "POST" && path === "/api/v1/files/upload") return null;
  const storage =
    (method === "PUT" && /^\/api\/v1\/storage\/[^/]+\/kv\/[^/]+$/.test(path)) ||
    (method === "POST" && /^\/api\/v1\/storage\/[^/]+\/collections\/[^/]+$/.test(path)) ||
    (method === "PATCH" && /^\/api\/v1\/storage\/[^/]+\/collections\/[^/]+\/[^/]+$/.test(path));
  return storage ? 327680 : 262144;
}

export async function readBounded(req: Request, maxBytes: number, signal = req.signal) {
  const tooLarge = () =>
    new AppException("PAYLOAD_TOO_LARGE", "请求正文超出传输限制", { layer: "transport", maxBytes });
  if (Number(req.headers.get("content-length")) > maxBytes) throw tooLarge();
  const reader = req.body?.getReader();
  if (!reader) return Buffer.alloc(0);
  // Keep memory bounded even for a stream of many tiny chunks.
  let bytes = Buffer.alloc(0);
  let total = 0;
  const abort = () => {
    void reader.cancel().catch(() => {});
  };
  signal.addEventListener("abort", abort, { once: true });
  try {
    for (;;) {
      signal.throwIfAborted();
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (done) break;
      const needed = total + value.byteLength;
      if (needed > maxBytes) throw tooLarge();
      if (needed > bytes.length) {
        const next = Buffer.allocUnsafe(
          Math.min(maxBytes, Math.max(needed, bytes.length * 2, 16384)),
        );
        bytes.copy(next, 0, 0, total);
        bytes = next;
      }
      bytes.set(value, total);
      total = needed;
    }
    return bytes.subarray(0, total);
  } catch (e) {
    abort();
    throw e;
  } finally {
    signal.removeEventListener("abort", abort);
    reader.releaseLock();
  }
}

export const bodyLimitMiddleware = createMiddleware<ApiEnv>(async (c, next) => {
  const limit = transportLimit(c.req.method, c.req.path);
  const req = c.req.raw;
  if (limit !== null && (req.body || req.headers.has("content-length"))) {
    const bytes = await readBounded(req, limit);
    if (req.body)
      c.req.raw = new Request(req.url, {
        method: req.method,
        headers: req.headers,
        body: bytes,
        signal: req.signal,
      });
  }
  await next();
});
