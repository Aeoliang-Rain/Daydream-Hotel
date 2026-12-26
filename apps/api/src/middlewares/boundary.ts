import { timingSafeEqual } from "node:crypto";
import { createMiddleware } from "hono/factory";
import { browserContext, nativeMarker } from "../lib/auth.js";
import { AppException, fail } from "../lib/http.js";
import { applyPreservedHeaders } from "../lib/response.js";
import type { ApiEnv } from "../types.js";
import { peer } from "./rate-limit.js";

export const authHeaderFinalizerMiddleware = createMiddleware<ApiEnv>(async (c, next) => {
  const h = c.req.raw.headers;
  if (c.req.path === "/api/v1/auth/native/session" && (browserContext(h) || !nativeMarker(h)))
    return fail(c, "FORBIDDEN_BROWSER_CONTEXT", "仅允许原生客户端");
  if (
    h.has("x-daydream-auth-mode") ||
    ((h.has("authorization") || h.has("x-daydream-client")) && browserContext(h))
  )
    return fail(c, "AUTH_REQUIRED", "混合凭据");
  c.header("Cache-Control", "private, no-store");
  c.header("Referrer-Policy", "no-referrer");
  c.header("X-Content-Type-Options", "nosniff");
  await next();
  applyPreservedHeaders(c);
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
  if (method === "POST" && path === "/api/v1/auth/invite-registration") return 4096;
  if (method === "POST" && path === "/api/v1/files/upload") return null;
  if (
    method === "POST" &&
    [
      "/api/v1/catalog/packages/quarantine-upload",
      "/api/v1/internal/catalog/provenance-drafts",
    ].includes(path)
  )
    return 16 * 1024 * 1024;
  if (method === "POST" && path === "/api/v1/chat/media/upload") return 11 * 1024 * 1024;
  const storage =
    (method === "PUT" && /^\/api\/v1\/storage\/[^/]+\/kv\/[^/]+$/.test(path)) ||
    (method === "POST" && /^\/api\/v1\/storage\/[^/]+\/collections\/[^/]+$/.test(path)) ||
    (method === "POST" && /^\/api\/v1\/storage\/[^/]+\/collections\/[^/]+\/batch$/.test(path)) ||
    (method === "PATCH" && /^\/api\/v1\/storage\/[^/]+\/collections\/[^/]+\/[^/]+$/.test(path));
  return storage ? 327680 : 262144;
}

export async function readBounded(
  req: Request | Response,
  maxBytes: number,
  signal = "signal" in req ? req.signal : new AbortController().signal,
) {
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
  if (
    limit === null &&
    Number(req.headers.get("content-length")) > 16777216 &&
    c.req.path.startsWith("/api/v1/catalog/")
  )
    throw new AppException("PAYLOAD_TOO_LARGE", "文件过大");
  if (limit !== null && (req.body || req.headers.has("content-length"))) {
    if (limit > 327680) {
      if (Number(req.headers.get("content-length")) > limit)
        throw new AppException("PAYLOAD_TOO_LARGE", "请求过大");
      let used = 0;
      if (req.body)
        c.req.raw = new Request(req, {
          body: req.body.pipeThrough(
            new TransformStream({
              transform(chunk, controller) {
                used += chunk.byteLength;
                if (used > limit) throw new AppException("PAYLOAD_TOO_LARGE", "请求过大");
                controller.enqueue(chunk);
              },
            }),
          ),
          duplex: "half",
        } as RequestInit);
      return next();
    }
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
