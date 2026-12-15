import { createHash } from "node:crypto";
import type { Context } from "hono";
import { AppException } from "../lib/http.js";
import type { ApiEnv } from "../types.js";

function deny(seconds: number): never {
  throw new AppException("RATE_LIMITED", "请求过于频繁，请稍后重试", {
    retryAfterSeconds: Math.max(1, Math.ceil(seconds)),
  });
}
export class BoundedRateLimiter {
  private readonly buckets = new Map<string, { count: number; resetAt: number }>();
  readonly maxEntries = 4096;
  constructor(
    readonly maxRequests: number,
    readonly windowMs: number,
    private nowFn = Date.now,
  ) {}
  consume(rawKey: string) {
    const key = createHash("sha256").update(rawKey).digest("hex");
    const now = this.nowFn();
    const existing = this.buckets.get(key);
    if (existing && existing.resetAt > now) {
      if (existing.count >= this.maxRequests) deny((existing.resetAt - now) / 1000);
      existing.count++;
      return;
    }
    if (!existing && this.buckets.size >= this.maxEntries) {
      let first = Number.POSITIVE_INFINITY;
      for (const [k, b] of this.buckets) {
        if (b.resetAt <= now) this.buckets.delete(k);
        else first = Math.min(first, b.resetAt);
      }
      if (this.buckets.size >= this.maxEntries) deny(Math.min(60, (first - now) / 1000));
    }
    this.buckets.set(key, { count: 1, resetAt: now + this.windowMs });
  }
}
export function createLimiters(now = Date.now) {
  return {
    ipAuthBurstLimiter: new BoundedRateLimiter(60, 300000, now),
    loginAccountLimiter: new BoundedRateLimiter(12, 300000, now),
    inviteRegisterLimiter: new BoundedRateLimiter(5, 600000, now),
    passwordChangeLimiter: new BoundedRateLimiter(8, 600000, now),
    passkeyAuthLimiter: new BoundedRateLimiter(20, 300000, now),
    fileUploadLimiter: new BoundedRateLimiter(30, 300000, now),
    storageWriteLimiter: new BoundedRateLimiter(120, 60000, now),
    socialAnnounceLimiter: new BoundedRateLimiter(10, 600000, now),
    consentWriteLimiter: new BoundedRateLimiter(30, 60000, now),
    egressAuditLimiter: new BoundedRateLimiter(120, 60000, now),
  };
}
export function peer(c: Context<ApiEnv>) {
  return c.env?.incoming?.socket?.remoteAddress;
}
export function extractClientIp(c: Context<ApiEnv>) {
  const ip = c.get("proxyVerified") && c.req.header("x-real-ip")?.trim();
  return (ip && ip.length <= 64 ? ip : peer(c)) || "inproc-local";
}
