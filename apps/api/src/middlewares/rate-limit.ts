import { createHash } from "node:crypto";
import { isIP } from "node:net";
import type { Context } from "hono";
import { AppException } from "../lib/http.js";
import type { ApiEnv } from "../types.js";

const MAX_EVICT_PROBE = 64;

function deny(seconds: number): never {
  throw new AppException("RATE_LIMITED", "请求过于频繁，请稍后重试", {
    retryAfterSeconds: Math.max(1, Math.ceil(seconds)),
  });
}

function expandIpv6(address: string): number[] | null {
  const halves = address.split("::");
  if (halves.length > 2) return null;

  const parsePart = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(":");
    const groups: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i]!;
      if (token.includes(".")) {
        if (i !== tokens.length - 1 || isIP(token) !== 4) return null;
        const octets = token.split(".").map(Number);
        if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255))
          return null;
        groups.push((octets[0]! << 8) | octets[1]!, (octets[2]! << 8) | octets[3]!);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(token)) return null;
        groups.push(Number.parseInt(token, 16));
      }
    }
    return groups;
  };

  const left = parsePart(halves[0] ?? "");
  if (!left) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const right = parsePart(halves[1] ?? "");
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...Array.from({ length: missing }, () => 0), ...right];
}

/**
 * Normalizes client IPs for rate limiting:
 * - Unwraps IPv4-mapped IPv6 (`::ffff:a.b.c.d` or `::ffff:xxxx:yyyy`) to canonical IPv4
 * - Collapses non-loopback IPv6 addresses to their `/64` prefix so rotating host
 *   bits within a single `/64` allocation cannot multiply rate-limit buckets.
 */
export function normalizeClientIp(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "inproc-local";
  let candidate = trimmed;
  if (candidate.startsWith("[") && candidate.endsWith("]")) {
    candidate = candidate.slice(1, -1);
  }
  const zoneIndex = candidate.indexOf("%");
  if (zoneIndex >= 0) candidate = candidate.slice(0, zoneIndex);

  const version = isIP(candidate);
  if (version === 4) return candidate;
  if (version !== 6) return trimmed;

  const groups = expandIpv6(candidate);
  if (!groups) return candidate.toLowerCase();

  // IPv4-mapped IPv6 (::ffff:0:0/96) -> canonical IPv4
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    const g6 = groups[6]!;
    const g7 = groups[7]!;
    return `${g6 >> 8}.${g6 & 0xff}.${g7 >> 8}.${g7 & 0xff}`;
  }
  // Keep loopback distinct from ::/64.
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    groups[6] === 0 &&
    groups[7] === 1
  ) {
    return "::1";
  }

  return `${groups
    .slice(0, 4)
    .map((g) => g.toString(16).padStart(4, "0"))
    .join(":")}::/64`;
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
      // Refresh recency in O(1) for LRU eviction.
      this.buckets.delete(key);
      this.buckets.set(key, existing);
      if (existing.count >= this.maxRequests) deny((existing.resetAt - now) / 1000);
      existing.count++;
      return;
    }
    if (existing) this.buckets.delete(key);

    if (this.buckets.size >= this.maxEntries) {
      this.evictOne(now);
    }
    this.buckets.set(key, { count: 1, resetAt: now + this.windowMs });
  }

  private evictOne(now: number): void {
    let probed = 0;
    let softVictim: string | undefined;
    let oldestVictim: string | undefined;

    for (const [k, b] of this.buckets) {
      if (b.resetAt <= now) {
        this.buckets.delete(k);
        if (this.buckets.size < this.maxEntries) return;
        continue;
      }
      if (oldestVictim === undefined) oldestVictim = k;
      if (softVictim === undefined && b.count < this.maxRequests) {
        softVictim = k;
      }
      probed++;
      if (probed >= MAX_EVICT_PROBE && softVictim !== undefined) break;
      if (probed >= MAX_EVICT_PROBE) break;
    }

    if (this.buckets.size >= this.maxEntries) {
      const victim = softVictim ?? oldestVictim ?? this.buckets.keys().next().value;
      if (victim !== undefined) this.buckets.delete(victim);
    }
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
  };
}

export function createRouteLimiters(now = Date.now) {
  return {
    adminInviteLimiter: new BoundedRateLimiter(30, 60000, now),
    sourceMetaLimiter: new BoundedRateLimiter(60, 60000, now),
    chatBackupLimiter: new BoundedRateLimiter(60, 600000, now),
    chatPrekeyClaimLimiter: new BoundedRateLimiter(60, 60000, now),
  };
}

export function peer(c: Context<ApiEnv>) {
  return c.env?.incoming?.socket?.remoteAddress;
}

export function extractClientIp(c: Context<ApiEnv>) {
  const ip = c.get("proxyVerified") && c.req.header("x-real-ip")?.trim();
  return normalizeClientIp((ip && ip.length <= 64 ? ip : peer(c)) || "inproc-local");
}
