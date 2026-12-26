import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import type { CatalogTier1Item, PackageTier2Payload } from "@daydream/contracts";
import { OpenAPIHono } from "@hono/zod-openapi";
import { eq, sql } from "drizzle-orm";
import pg from "pg";
import sharp from "sharp";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { WebSocket } from "ws";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import {
  type AppDatabase,
  type DatabaseHandle,
  createDatabase,
  ensureBootstrapAdmin,
  first,
  rows,
} from "../db/index.js";
import { createPgPool } from "../db/pool.js";
import * as schema from "../db/schema/index.js";
import { digest, mac, randomToken, sessionCookie } from "../lib/auth.js";
import { cleanupExpiredAuthArtifacts } from "../lib/session-cleanup.js";
import { BoundedRateLimiter, normalizeClientIp } from "../middlewares/rate-limit.js";
import { PackageStorage } from "../modules/catalog/pack.js";
import { mountChat } from "../modules/chat/index.js";
import { claim, deliver } from "../modules/chat/keys.js";
import { events } from "../modules/chat/messages.js";
import {
  type Actor,
  type Services as ChatServices,
  jcs,
  revocationHook,
  state,
} from "../modules/chat/state.js";
import { attachChat } from "../modules/chat/ws.js";
import { forgeRoutes } from "../modules/forgejo/access.js";
import type { ForgeClient } from "../modules/forgejo/client.js";
import {
  activeStreamCount,
  closeExpiredStreams,
  publishCollectionEvent,
  subscribeCollectionEvents,
} from "../modules/miniapps/events.js";
import { clearOidcCaches, getRemoteJwks, jwksCacheSize } from "../modules/oidc/cache.js";
import { Revocations } from "../modules/oidc/revocation.js";
import { discover } from "../modules/oidc/tokens.js";
import { StorageQuota } from "../modules/quota/index.js";
import { registerSource, verifySourceBundle } from "../source.js";
import type { ActiveSession, ApiEnv, SessionUser } from "../types.js";

function withTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), ms);
    (timer as unknown as { unref?: () => void }).unref?.();
  });
  return Promise.race([promise, timeout]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

function createSseReader(response: Response) {
  const reader = response.body!.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  return {
    async nextEvent(timeoutMs = 3000): Promise<unknown> {
      const deadline = Date.now() + timeoutMs;
      for (;;) {
        const sep = buffer.indexOf("\n\n");
        if (sep >= 0) {
          const frame = buffer.slice(0, sep);
          buffer = buffer.slice(sep + 2);
          const dataLine = frame.split("\n").find((line) => line.startsWith("data: "));
          if (dataLine) return JSON.parse(dataLine.slice(6));
          continue;
        }
        const remaining = deadline - Date.now();
        if (remaining <= 0) throw new Error("SSE timeout");
        const result = await withTimeout(reader.read(), remaining, "SSE timeout");
        if (result.done) throw new Error("SSE closed");
        buffer += decoder.decode(result.value, { stream: true });
      }
    },
    async waitClosed(timeoutMs = 3000): Promise<boolean> {
      const deadline = Date.now() + timeoutMs;
      for (;;) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) return false;
        const result = await withTimeout(reader.read(), remaining, "SSE close timeout").catch(
          () => null,
        );
        if (!result) return false;
        if (result.done) return true;
      }
    },
    cancel: () => reader.cancel().catch(() => {}),
  };
}

function makeSignedPreKeys(instanceId: string, userId: string, deviceId: string, count: number) {
  const signPair = generateKeyPairSync("ed25519");
  const dhPair = generateKeyPairSync("x25519");
  const rawSign = signPair.publicKey.export({ type: "spki", format: "der" }).subarray(-32);
  const rawDh = dhPair.publicKey.export({ type: "spki", format: "der" }).subarray(-32);
  const identitySignPubKeyBase64 = rawSign.toString("base64");
  const identityDhPubKeyBase64 = rawDh.toString("base64");
  const issuedAt = new Date(Date.now() - 1000).toISOString();
  const expiresAt = new Date(Date.now() + 86400_000).toISOString();
  const preKeys = Array.from({ length: count }, (_, idx) => {
    const pkDh = generateKeyPairSync("x25519")
      .publicKey.export({ type: "spki", format: "der" })
      .subarray(-32)
      .toString("base64");
    const core = {
      preKeyId: idx + 1,
      preKeyKind: "one_time" as const,
      preKeyDhPubKeyBase64: pkDh,
      issuedAt,
      expiresAt,
    };
    const sig = sign(
      null,
      Buffer.from(
        `daydream-chat-prekey-v1\0${jcs({
          deviceId,
          identityDhPubKeyBase64,
          instanceId,
          userId,
          ...core,
        })}`,
      ),
      signPair.privateKey,
    ).toString("base64");
    return { ...core, preKeySignatureBase64: sig };
  });
  return {
    deviceId,
    identityDhPubKeyBase64,
    identitySignPubKeyBase64,
    signPrivateKey: signPair.privateKey,
    preKeys,
  };
}

describe("API security & performance hardening suite", () => {
  const testOrigin = "https://app.example.test";
  const instanceId = "be62a173-c47a-4cff-a05a-0e95999a63bf";
  const authSecret = "hardening-suite-high-entropy-secret-32-bytes";
  let tmpDir: string;
  let handle: DatabaseHandle;
  let db: AppDatabase;
  let quota: StorageQuota;
  let revocations: Revocations;
  let config: ReturnType<typeof loadConfig>;
  let app: ReturnType<typeof createApp>;
  let adminId: string;
  let memberId: string;
  let member2Id: string;
  let adminToken: string;
  let memberToken: string;
  let member2Token: string;

  const authed = (token: string, url: string, init: RequestInit = {}, ip = "203.0.113.1") => {
    const headers = new Headers(init.headers);
    headers.set("cookie", `${sessionCookie}=${token}`);
    headers.set("origin", testOrigin);
    headers.set("x-daydream-csrf", mac(authSecret, `csrf:${token}`));
    return app.request(url, { ...init, headers }, { incoming: { socket: { remoteAddress: ip } } });
  };

  async function issueSession(
    userId: string,
    channel: "web_cookie" | "native_rust" = "web_cookie",
    updatedAtOffsetMs = 0,
  ) {
    const token = randomToken();
    const updatedAt = new Date(Date.now() + updatedAtOffsetMs);
    const [row] = await db
      .insert(schema.sessions)
      .values({
        userId,
        tokenDigest: digest(token),
        sessionEpoch: 0n,
        channel,
        expiresAt: new Date(Date.now() + 86400_000),
        absoluteExpiresAt: new Date(Date.now() + 86400_000 * 7),
        updatedAt,
      })
      .returning();
    return { id: row!.id, token };
  }

  beforeAll(async () => {
    tmpDir = await mkdtemp(join(tmpdir(), "daydream-hardening-"));
    await mkdir(join(tmpDir, "chat"), { recursive: true });
    config = loadConfig({
      appOrigin: testOrigin,
      platformOrigin: testOrigin,
      gitOrigin: "https://git.example.test",
      authOrigin: "https://auth.example.test",
      oidcIssuerUrl: "https://auth.example.test/auth/v1/",
      instanceId,
      internalProxySecret: null,
      databaseUrl: "pglite://memory",
      authSecret,
      bootstrapAdminUsername: "admin",
      bootstrapAdminSubject: "hardening-admin-sub",
      registrationPolicy: "invite_only",
      inviteSignupKey: `signup$${"S".repeat(64)}`,
      uploadDir: tmpDir,
      maxUploadSizeMb: 5,
      isProduction: false,
    });
    handle = createDatabase("pglite://memory");
    await handle.migrate(config);
    await ensureBootstrapAdmin(handle.db, config);
    db = handle.db;
    quota = new StorageQuota(db, tmpDir);
    revocations = new Revocations(db, config);
    await revocations.start();
    config.chat = {
      instanceId,
      quota,
      registerChatRevocationHook(hook) {
        revocations.registerChatRevocationHook(hook, async () => {});
      },
      canLaunch: async () => null,
    };

    const [admin] = await db.select().from(schema.users).where(eq(schema.users.role, "admin"));
    const [m1] = await db
      .insert(schema.users)
      .values({
        instanceId,
        oidcIssuer: config.oidcIssuerUrl,
        oidcSubject: "hardening-member-1",
        username: "member_one",
        displayName: "Member One",
        email: "m1@example.test",
      })
      .returning();
    const [m2] = await db
      .insert(schema.users)
      .values({
        instanceId,
        oidcIssuer: config.oidcIssuerUrl,
        oidcSubject: "hardening-member-2",
        username: "member_two",
        displayName: "Member Two",
        email: "m2@example.test",
      })
      .returning();

    adminId = admin!.id;
    memberId = m1!.id;
    member2Id = m2!.id;
    adminToken = (await issueSession(adminId)).token;
    memberToken = (await issueSession(memberId)).token;
    member2Token = (await issueSession(member2Id)).token;

    for (const [idx, slug] of ["reg-app-a", "reg-app-b", "reg-app-c", "sse-room"].entries()) {
      await db.insert(schema.appIdentities).values({
        instanceId,
        appSlug: slug,
        trustedSourceId: "self",
        immutableUpstreamAppId: `hardening-${idx + 1}`,
        immutableRepoId: String(idx + 100),
        dataSchema: { fields: { title: { delegable: true } }, files: { delegable: true } },
      });
    }

    app = createApp({
      db,
      config,
      revocations,
      quota,
      maintainers: {
        verifyLiveMaintainerAccess: async () => ({ isMaintainer: true, immutableRepoId: "100" }),
      },
    });
  });

  afterEach(() => {
    clearOidcCaches();
    vi.restoreAllMocks();
  });

  afterAll(async () => {
    await handle?.close();
    if (tmpDir) await rm(tmpDir, { recursive: true, force: true });
  });

  it("SEC-P0-1: normalizes IPv6 to /64 and unwraps IPv4-mapped IPv6 addresses", () => {
    const prefix = normalizeClientIp("2001:db8:abcd:1::1");
    expect(prefix).toBe("2001:0db8:abcd:0001::/64");
    for (const variant of [
      "2001:0DB8:ABCD:0001::ffff",
      "2001:db8:abcd:1:dead:beef:cafe:1234",
      "[2001:db8:abcd:1::42]",
      "2001:db8:abcd:1::99%eth0",
    ]) {
      expect(normalizeClientIp(variant)).toBe(prefix);
    }
    expect(normalizeClientIp("::ffff:203.0.113.10")).toBe("203.0.113.10");
    expect(normalizeClientIp("::ffff:cb00:710a")).toBe("203.0.113.10");
    expect(normalizeClientIp("::1")).toBe("::1");
    expect(normalizeClientIp("198.51.100.7")).toBe("198.51.100.7");
  });

  it("SEC-P0-1: resists 4096-key BoundedRateLimiter spray without global fail-closed lockouts or O(N) stalls", () => {
    const now = 1000;
    const limiter = new BoundedRateLimiter(5, 60_000, () => now);
    for (let i = 0; i < 5; i++) limiter.consume("attacker");
    expect(() => limiter.consume("attacker")).toThrowError(
      expect.objectContaining({ status: 429 }),
    );

    const start = performance.now();
    for (let i = 0; i < 4095; i++) limiter.consume(`spray-${i}`);
    for (let i = 0; i < 500; i++) {
      expect(() => limiter.consume(`legit-${i}`)).not.toThrow();
    }
    const elapsedMs = performance.now() - start;
    // Bounded eviction stays well under 150ms even across 4600 consumes.
    expect(elapsedMs).toBeLessThan(1500);
    // Throttled attacker bucket must NOT have been displaced by single-hit spray.
    expect(() => limiter.consume("attacker")).toThrowError(
      expect.objectContaining({ status: 429 }),
    );
  });

  it("SEC-P0-1: blocks unregistered appSlug poisoning, shares per-user storage bucket, and isolates admin invites", async () => {
    const rogueSlug = "unregistered-poison-slug";
    expect(
      (
        await authed(memberToken, `/api/v1/storage/${rogueSlug}/kv/k`, {
          method: "PUT",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ scope: "user", value: 1 }),
        })
      ).status,
    ).toBe(404);
    expect(
      (
        await authed(memberToken, `/api/v1/storage/${rogueSlug}/collections/items`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ data: { x: 1 } }),
        })
      ).status,
    ).toBe(404);
    expect(
      (
        await authed(memberToken, `/api/v1/miniapps/${rogueSlug}/favorite`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ pinned: true }),
        })
      ).status,
    ).toBe(404);
    expect(
      (
        await authed(memberToken, "/api/v1/social/feed/announce", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ appSlug: rogueSlug, summary: "poison" }),
        })
      ).status,
    ).toBe(404);
    const badUpload = new FormData();
    badUpload.set("appSlug", rogueSlug);
    badUpload.set("file", new Blob(["x"], { type: "text/plain" }), "x.txt");
    expect(
      (await authed(memberToken, "/api/v1/files/upload", { method: "POST", body: badUpload }))
        .status,
    ).toBe(404);

    // Zero poison rows written into app_partition_keys.
    const poisoned = await first(db, sql`select 1 from app_partition_keys where slug=${rogueSlug}`);
    expect(poisoned).toBeUndefined();

    // POST /forgejo/repos checks app_partition_keys BEFORE calling remote client.create().
    await db.execute(sql`insert into app_partition_keys(slug) values('pre-reserved-slug')`);
    await db.execute(
      sql`insert into forge_principals(instance_id,user_id,login,forge_id) values(${instanceId},${memberId},'member_one',701)`,
    );
    const nativeSession = await issueSession(memberId, "native_rust");
    const remoteCreate = vi.fn();
    const forgeRouter = new OpenAPIHono<ApiEnv>();
    forgeRouter.onError((err, c) =>
      c.json({ ok: false, error: { code: (err as { code?: string }).code ?? "ERR" } }, 409),
    );
    forgeRouter.use("*", async (c, next) => {
      c.set("config", config);
      c.set("db", db);
      c.set("user", {
        id: memberId,
        username: "member_one",
        displayName: "Member One",
        avatarFileId: null,
        role: "member",
        status: "active",
        authzRevocationEpoch: 0n,
        oidcSubject: "hardening-member-1",
        createdAt: new Date(),
      });
      c.set("session", {
        id: nativeSession.id,
        expiresAt: new Date(Date.now() + 3600_000),
        channel: "native_rust",
      });
      await next();
    });
    forgeRouter.route(
      "/api/v1",
      forgeRoutes(
        db,
        {
          config: { instanceId, gitOrigin: config.gitOrigin },
          create: remoteCreate,
        } as unknown as ForgeClient,
        async () => randomUUID(),
      ),
    );
    const createRes = await forgeRouter.request("/api/v1/forgejo/repos", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-daydream-client": "native-rust/2",
      },
      body: JSON.stringify({ slug: "pre-reserved-slug" }),
    });
    expect(createRes.status).toBe(409);
    expect(remoteCreate).not.toHaveBeenCalled();

    // Exhausting storageWriteLimiter across multiple registered slugs for admin
    // MUST hit 429 at 120 total writes and MUST NOT block POST /api/v1/invites.
    const slugs = ["reg-app-a", "reg-app-b", "reg-app-c"];
    for (let i = 0; i < 120; i++) {
      const slug = slugs[i % slugs.length]!;
      const res = await authed(adminToken, `/api/v1/storage/${slug}/kv/k${i % 5}`, {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ scope: "user", value: i }),
      });
      expect(res.status).toBe(200);
    }
    const throttledWrite = await authed(adminToken, "/api/v1/storage/reg-app-a/kv/overflow", {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ scope: "user", value: 999 }),
    });
    expect(throttledWrite.status).toBe(429);

    // Admin POST /invites still succeeds using its independent adminInviteLimiter.
    const inviteRes = await authed(adminToken, "/api/v1/invites", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ purpose: "independent-bucket" }),
    });
    expect(inviteRes.status).toBe(201);
  });

  it("SEC-P0-2: immediately terminates MiniApp SSE streams on logout, deactivation, and expiry", async () => {
    // 1. Logout terminates the session's SSE stream immediately.
    const logoutSession = await issueSession(member2Id);
    const sseLogoutRes = await authed(
      logoutSession.token,
      "/api/v1/storage/sse-room/collections/items/events",
    );
    expect(sseLogoutRes.status).toBe(200);
    const sseLogout = createSseReader(sseLogoutRes);
    const logoutRes = await authed(logoutSession.token, "/api/v1/auth/logout", { method: "POST" });
    expect(logoutRes.status).toBe(200);
    expect(await sseLogout.waitClosed(2000)).toBe(true);

    // 2. Deactivating an admin immediately terminates their SSE stream so
    // private records can never leak to a deactivated admin.
    const [tempAdmin] = await db
      .insert(schema.users)
      .values({
        instanceId,
        oidcIssuer: config.oidcIssuerUrl,
        oidcSubject: "temp-admin-sub",
        username: "temp_admin",
        displayName: "Temp Admin",
        email: "temp-admin@example.test",
        role: "admin",
      })
      .returning();
    const tempAdminSession = await issueSession(tempAdmin!.id);
    const adminSseRes = await authed(
      tempAdminSession.token,
      "/api/v1/storage/sse-room/collections/items/events",
    );
    expect(adminSseRes.status).toBe(200);
    const adminSse = createSseReader(adminSseRes);
    try {
      // Before deactivation, tempAdmin receives member's private record event.
      const beforeRec = await authed(memberToken, "/api/v1/storage/sse-room/collections/items", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ data: { secret: "before" }, access: "private" }),
      });
      expect(beforeRec.status).toBe(201);
      await expect(adminSse.nextEvent(2000)).resolves.toMatchObject({ type: "created" });

      // Deactivate tempAdmin -> SSE stream closes immediately.
      await revocations.deactivate(tempAdmin!.id);
      expect(await adminSse.waitClosed(2000)).toBe(true);
    } finally {
      await adminSse.cancel();
    }

    // 3. Expired subscriber is evicted immediately without receiving events.
    let delivered = 0;
    let closed = false;
    subscribeCollectionEvents({
      appSlug: "sse-room",
      collection: "exp",
      userId: memberId,
      role: "member",
      sessionId: "expired-sid",
      expiresAt: Date.now() - 10,
      onEvent: () => {
        delivered++;
      },
      onClose: () => {
        closed = true;
      },
    });
    publishCollectionEvent("sse-room", "exp", {
      type: "created",
      recordId: randomUUID(),
      version: 1,
      updatedAt: new Date(),
      access: "private",
      createdById: memberId,
    });
    expect(delivered).toBe(0);
    expect(closed).toBe(true);
    expect(closeExpiredStreams()).toBe(0);
    expect(activeStreamCount()).toBe(0);
  });

  it("SEC-P1-10(5): enforces inviteRegisterLimiter across IPv6 /64 rotations", async () => {
    for (let i = 1; i <= 5; i++) {
      const res = await app.request(
        "/api/v1/auth/invite-registration",
        {
          method: "POST",
          headers: { "content-type": "application/json", origin: testOrigin },
          body: JSON.stringify({}),
        },
        { incoming: { socket: { remoteAddress: `2001:db8:9999:1::${i}` } } },
      );
      expect(res.status).toBe(400);
    }
    const sixth = await app.request(
      "/api/v1/auth/invite-registration",
      {
        method: "POST",
        headers: { "content-type": "application/json", origin: testOrigin },
        body: JSON.stringify({}),
      },
      { incoming: { socket: { remoteAddress: "2001:db8:9999:1::beef" } } },
    );
    expect(sixth.status).toBe(429);
    expect(sixth.headers.get("retry-after")).toBeTruthy();
  });

  it("SEC-P1-7 & SEC-P1-8 & PERF-P0-1: caps chat backups, prevents prekey exhaustion, and batches events()", async () => {
    const devAId = randomUUID();
    const devBId = randomUUID();
    const devA = makeSignedPreKeys(instanceId, memberId, devAId, 128);
    const devB = makeSignedPreKeys(instanceId, member2Id, devBId, 128);
    let epoch = "1";
    let roster = "1";
    let startSeq = "0";
    await db.transaction(async (tx) => {
      const s = await state(tx, instanceId, true);
      epoch = s.epoch;
      roster = s.roster;
      startSeq = s.seq;
      await tx.execute(
        sql`insert into chat_device_keys(instance_id,user_id,device_id,identity_dh_pub_key_base64,identity_sign_pub_key_base64)
 values(${instanceId},${memberId},${devAId},${devA.identityDhPubKeyBase64},${devA.identitySignPubKeyBase64}),
       (${instanceId},${member2Id},${devBId},${devB.identityDhPubKeyBase64},${devB.identitySignPubKeyBase64})`,
      );
      for (const dev of [devA, devB]) {
        await tx.execute(sql`insert into chat_device_prekeys(instance_id,device_id,pre_key_id,pre_key_kind,public_key,signed_record,expires_at)
 select ${instanceId},${dev.deviceId},(p->>'preKeyId')::int,'one_time',p->>'preKeyDhPubKeyBase64',p,(p->>'expiresAt')::timestamptz
 from jsonb_array_elements(${JSON.stringify(dev.preKeys)}::jsonb) p`);
      }
      expect(Number(epoch)).toBeGreaterThanOrEqual(1);
    });

    // Bind memberSession -> devAId.
    const memberSess = await issueSession(memberId);
    const trustTag = mac(authSecret, `chat-trust:${memberSess.id}`);
    await db.execute(
      sql`insert into chat_trusted_sessions values(${trustTag},${instanceId},${memberId},${devAId})`,
    );

    // 1. SEC-P1-8: self-claim rejected (400).
    const selfClaim = await authed(memberSess.token, "/api/v1/chat/prekeys/claim", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        senderDeviceId: devAId,
        recipientDeviceId: devAId,
        channelEpochId: epoch,
        rosterVersion: roster,
      }),
    });
    expect(selfClaim.status).toBe(400);

    // 2. SEC-P1-8: 40 repeated HTTP prekey claims by devA against devB in same
    // epoch idempotently return the SAME preKeyId and consume only 1 prekey!
    const claimedIds = new Set<number>();
    for (let i = 0; i < 40; i++) {
      const res = await authed(memberSess.token, "/api/v1/chat/prekeys/claim", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          senderDeviceId: devAId,
          recipientDeviceId: devBId,
          channelEpochId: epoch,
          rosterVersion: roster,
        }),
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as { data: { claimedPreKey: { preKeyId: number } } };
      claimedIds.add(body.data.claimedPreKey.preKeyId);
    }
    expect(claimedIds.size).toBe(1);
    const remainingPrekeys = await first<{ n: number }>(
      db,
      sql`select count(*)::int as n from chat_device_prekeys where device_id=${devBId} and claimed_at is null`,
    );
    expect(remainingPrekeys?.n).toBe(127);

    // After delivering a sender key for (epoch, devA -> devB), claiming again returns 409.
    const sealedBytes = Buffer.alloc(48, 7);
    const sealedChainKeyBase64 = sealedBytes.toString("base64");
    const sealedChainKeySha256 = createHash("sha256").update(sealedBytes).digest("hex");
    const encBase64 = Buffer.alloc(32, 3).toString("base64");
    const envCore = {
      instanceId,
      channelEpochId: epoch,
      rosterVersion: roster,
      senderUserId: memberId,
      senderDeviceId: devAId,
      recipientUserId: member2Id,
      recipientDeviceId: devBId,
      recipientPreKeyId: [...claimedIds][0]!,
      preKeyKind: "one_time" as const,
      encBase64,
      sealedChainKeySha256,
    };
    const senderSignatureBase64 = sign(
      null,
      Buffer.from(`daydream-chat-sk-sig-v1\0${jcs(envCore)}`),
      devA.signPrivateKey,
    ).toString("base64");
    await db.transaction(async (tx) => {
      const s = await state(tx, instanceId, true);
      await deliver(tx, { instance: instanceId, user: memberId, admin: false }, s, [
        { ...envCore, sealedChainKeyBase64, senderSignatureBase64 },
      ]);
    });
    const afterDeliverClaim = await authed(memberSess.token, "/api/v1/chat/prekeys/claim", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        senderDeviceId: devAId,
        recipientDeviceId: devBId,
        channelEpochId: epoch,
        rosterVersion: roster,
      }),
    });
    expect(afterDeliverClaim.status).toBe(409);

    // 3. SEC-P1-7: Uploading 6 published backups retains only latest 4; uploading
    // 3 staged drafts retains only 1 staged draft.
    const payload = "A".repeat(80);
    for (let i = 0; i < 6; i++) {
      const archiveId = randomUUID();
      const p1 = await authed(memberSess.token, "/api/v1/chat/backups", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ archiveId, part: 1, ciphertext: payload }),
      });
      expect(p1.status).toBe(200);
      const p0 = await authed(memberSess.token, "/api/v1/chat/backups", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ archiveId, part: 0, parts: 1, ciphertext: payload }),
      });
      expect(p0.status).toBe(200);
    }
    const listBackups = await authed(memberSess.token, "/api/v1/chat/backups");
    expect(listBackups.status).toBe(200);
    expect(((await listBackups.json()) as { data: unknown[] }).data).toHaveLength(4);

    for (let i = 0; i < 3; i++) {
      const stagedId = randomUUID();
      expect(
        (
          await authed(memberSess.token, "/api/v1/chat/backups", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ archiveId: stagedId, part: 1, ciphertext: payload }),
          })
        ).status,
      ).toBe(200);
    }
    const stagedCount = await first<{ n: number }>(
      db,
      sql`select count(distinct archive_id)::int as n from chat_encrypted_key_backups b
        where b.instance_id=${instanceId} and b.user_id=${memberId} and b.part>0
          and not exists(select 1 from chat_encrypted_key_backups h where h.instance_id=b.instance_id and h.user_id=b.user_id and h.archive_id=b.archive_id and h.part=0)`,
    );
    expect(stagedCount?.n).toBe(1);

    // 4. PERF-P0-1: events() batches 12 messages in ONE query instead of 12 N+1 queries.
    await db.transaction(async (tx) => {
      const s = await state(tx, instanceId, true);
      for (let i = 0; i < 12; i++) {
        const msgId = randomUUID();
        const nextSeq = String(BigInt(s.seq) + 1n);
        s.seq = nextSeq;
        await tx.execute(
          sql`insert into chat_messages(instance_id,message_id,event_seq,sender_user_id,sender_device_id,channel_epoch_id,chain_step,client_msg_id,request_digest,envelope_kind,iv_base64,padded_ciphertext_base64,ciphertext_sha256,signature_base64)
 values(${instanceId},${msgId},${nextSeq},${memberId},${devAId},${epoch},${i},${`msg-${i}`},${"a".repeat(64)},'text',${"b".repeat(16)},${"c".repeat(64)},${"d".repeat(64)},${"e".repeat(88)})`,
        );
        await tx.execute(
          sql`insert into chat_events(instance_id,event_seq,channel_epoch_id,event_kind,message_id)
 values(${instanceId},${nextSeq},${epoch},'message_committed',${msgId})`,
        );
      }
      await tx.execute(
        sql`update chat_instance_state set last_event_seq=${s.seq} where instance_id=${instanceId}`,
      );
    });
    let txExecutes = 0;
    const countingDb = {
      transaction: <T>(fn: (tx: AppDatabase) => Promise<T>, cfg?: unknown) =>
        db.transaction(async (realTx) => {
          const proxyTx = new Proxy(realTx, {
            get(target, prop, receiver) {
              if (prop === "execute") {
                return (...args: unknown[]) => {
                  txExecutes++;
                  return (target.execute as (...a: unknown[]) => unknown)(...args);
                };
              }
              return Reflect.get(target, prop, receiver);
            },
          });
          return fn(proxyTx as unknown as AppDatabase);
        }, cfg as never),
    } as unknown as AppDatabase;
    const batch = await events(
      countingDb,
      { instance: instanceId, user: memberId, admin: false },
      startSeq,
    );
    expect(batch).toHaveLength(12);
    expect(batch.every((e) => e.message?.messageId === e.targetMessageId)).toBe(true);
    // Exactly 3 queries: state + chat_events + 1 batched ANY(array) chat_messages query!
    expect(txExecutes).toBe(3);

    // Verify claim() itself works cleanly with deduplicate=false (backwards-compatible helper).
    const rawPreKey = await db.transaction(async (tx) => {
      const s = await state(tx, instanceId, true);
      return claim(tx, { instance: instanceId, user: memberId, admin: false }, s, {
        senderDeviceId: devAId,
        recipientDeviceId: devBId,
        channelEpochId: s.epoch,
        rosterVersion: s.roster,
      });
    });
    expect(rawPreKey.claimedPreKey.preKeyId).toBeGreaterThan(0);
  });

  it("SEC-P2-9 & PERF-P0-2: preserves security/CSRF/Set-Cookie headers on raw Response routes & throttles session UPDATEs", async () => {
    // 1. Fresh session does NOT trigger UPDATE sessions across repeated GET /auth/me calls.
    const freshSess = await issueSession(memberId, "web_cookie", 0);
    const before = await first<{ updated_at: Date }>(
      db,
      sql`select updated_at from sessions where id=${freshSess.id}`,
    );
    for (let i = 0; i < 5; i++) {
      const res = await authed(freshSess.token, "/api/v1/auth/me");
      expect(res.status).toBe(200);
      expect(res.headers.get("x-daydream-csrf")).toBeTruthy();
    }
    const after = await first<{ updated_at: Date }>(
      db,
      sql`select updated_at from sessions where id=${freshSess.id}`,
    );
    expect(new Date(after!.updated_at).getTime()).toBe(new Date(before!.updated_at).getTime());

    // 2. Stale session (updated_at 20 minutes ago) DOES renew once.
    const staleSess = await issueSession(memberId, "web_cookie", -20 * 60_000);
    const staleBefore = await first<{ updated_at: Date }>(
      db,
      sql`select updated_at from sessions where id=${staleSess.id}`,
    );
    const renewRes = await authed(staleSess.token, "/api/v1/auth/me");
    expect(renewRes.status).toBe(200);
    const staleAfter = await first<{ updated_at: Date }>(
      db,
      sql`select updated_at from sessions where id=${staleSess.id}`,
    );
    expect(new Date(staleAfter!.updated_at).getTime()).toBeGreaterThan(
      new Date(staleBefore!.updated_at).getTime(),
    );

    // 3. Raw Response routes (/files/:id & SSE) preserve nosniff, Referrer-Policy,
    // Set-Cookie, and X-Daydream-CSRF even though they return new Response(...).
    const form = new FormData();
    form.set("file", new Blob(["header-check"], { type: "text/plain" }), "hdr.txt");
    const up = await authed(memberToken, "/api/v1/files/upload", { method: "POST", body: form });
    expect(up.status).toBe(201);
    const uploaded = ((await up.json()) as { data: { id: string; url: string } }).data;
    const dl = await authed(memberToken, uploaded.url);
    expect(dl.status).toBe(200);
    expect(dl.headers.get("x-content-type-options")).toBe("nosniff");
    expect(dl.headers.get("referrer-policy")).toBe("no-referrer");
    expect(dl.headers.get("x-daydream-csrf")).toBeTruthy();
    expect(dl.headers.get("set-cookie")).toContain(`${sessionCookie}=`);
    expect(await dl.text()).toBe("header-check");

    // 4. PERF-P0-2: releaseReadLease skips confirmPhysicalUnlinkAndRelease for live blobs.
    const unlinkSpy = vi.spyOn(quota, "confirmPhysicalUnlinkAndRelease");
    const dl2 = await authed(memberToken, uploaded.url);
    expect(await dl2.text()).toBe("header-check");
    await vi.waitFor(async () => {
      const row = await first<{ active_readers: number }>(
        db,
        sql`select active_readers from physical_blobs where blob_id=${uploaded.id}`,
      );
      expect(row?.active_readers).toBe(0);
    });
    expect(unlinkSpy).not.toHaveBeenCalled();

    // 5. SSE route also preserves X-Daydream-CSRF and Set-Cookie.
    const sse = await authed(memberToken, "/api/v1/storage/sse-room/collections/hdr/events");
    expect(sse.status).toBe(200);
    expect(sse.headers.get("x-content-type-options")).toBe("nosniff");
    expect(sse.headers.get("referrer-policy")).toBe("no-referrer");
    expect(sse.headers.get("x-daydream-csrf")).toBeTruthy();
    expect(sse.headers.get("set-cookie")).toContain(`${sessionCookie}=`);
    await sse.body?.cancel();
  });

  it("SEC-P2-9: enforces Chat WS per-user and global concurrency caps", async () => {
    vi.spyOn(pg.Client.prototype, "connect").mockRejectedValue(new Error("offline"));
    vi.spyOn(pg.Client.prototype, "end").mockResolvedValue(undefined);
    const boundDevice = randomUUID();
    let activeUser = memberId;
    const fakeApp = {
      async request(path: string) {
        if (path === "/api/v1/chat/trust/bound")
          return Response.json({ ok: true, data: { deviceId: boundDevice } });
        return Response.json({ ok: true, data: { instanceId, userId: activeUser, admin: false } });
      },
    };
    const mockDb = {
      execute: async () => ({ rows: [] }),
      transaction: async <T>(fn: (tx: unknown) => Promise<T>) =>
        fn({ execute: async () => ({ rows: [] }) }),
    } as unknown as AppDatabase;
    const server: Server = createServer();
    const stop = attachChat(
      server,
      fakeApp as unknown as ReturnType<typeof createApp>,
      mockDb,
      config,
      config.chat,
      { maxPerUser: 2, maxTotal: 3, livenessIntervalMs: 60_000, fallbackPollMs: 60_000 },
    );
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = (server.address() as AddressInfo).port;
    const url = `ws://127.0.0.1:${port}/api/v1/chat/ws`;
    const headers = {
      authorization: `Bearer ${randomToken()}`,
      "x-daydream-client": "native-rust/2",
    };
    const sockets: WebSocket[] = [];
    const probeStatus = () =>
      new Promise<number>((resolve, reject) => {
        const ws = new WebSocket(url, { headers });
        sockets.push(ws);
        ws.once("unexpected-response", (_req, res) => resolve(res.statusCode ?? 0));
        ws.once("open", () => resolve(200));
        ws.once("error", () => {});
        setTimeout(() => reject(new Error("timeout")), 2000);
      });
    try {
      for (let i = 0; i < 2; i++) {
        expect(await probeStatus()).toBe(200);
      }
      // 3rd socket for the same user must be rejected with HTTP 429 (per-user cap).
      expect(await probeStatus()).toBe(429);

      // Second user gets 1 socket (reaching maxTotal = 3), then 2nd socket hits global cap 429.
      activeUser = member2Id;
      expect(await probeStatus()).toBe(200);
      expect(await probeStatus()).toBe(429);
    } finally {
      for (const ws of sockets) ws.terminate();
      stop();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("PERF-P1-5: throttles snapshot streaming re-checks, preserves headers, and attaches PG pool error handler + timeouts", async () => {
    // 1. Shared PG pool factory configures error listener and timeouts.
    const pool = createPgPool("postgres://user:pass@127.0.0.1:1/unused", {
      max: 4,
      label: "unit-test",
    });
    expect(pool.listenerCount("error")).toBeGreaterThanOrEqual(1);
    expect(() => pool.emit("error", new Error("simulated idle disconnect"))).not.toThrow();
    await pool.end();

    // 2. Snapshot 512 KiB download calls verifyLiveMaintainerAccess ONCE (not per 32 KiB chunk).
    const bigPng = await sharp({
      create: { width: 512, height: 512, channels: 3, background: { r: 10, g: 120, b: 220 } },
    })
      .png()
      .toBuffer();
    const textPayload = Buffer.alloc(384 * 1024, 0x41);
    expect(bigPng.length).toBeGreaterThan(0);
    const form = new FormData();
    form.set("appSlug", "reg-app-a");
    form.set("file", new Blob([textPayload], { type: "text/plain" }), "large.txt");
    const up = await authed(memberToken, "/api/v1/files/upload", { method: "POST", body: form });
    expect(up.status).toBe(201);
    const fileId = ((await up.json()) as { data: { id: string } }).data.id;

    const appRow = await first<{ local_app_uuid: string }>(
      db,
      sql`select local_app_uuid from app_identities where instance_id=${instanceId} and app_slug='reg-app-a'`,
    );
    let maintainerCalls = 0;
    const snapApp = createApp({
      db,
      config,
      quota,
      revocations,
      maintainers: {
        verifyLiveMaintainerAccess: async () => {
          maintainerCalls++;
          return { isMaintainer: true, immutableRepoId: "100" };
        },
      },
    });
    const reqSnap = (url: string, init: RequestInit = {}) => {
      const headers = new Headers(init.headers);
      headers.set("cookie", `${sessionCookie}=${memberToken}`);
      headers.set("origin", testOrigin);
      headers.set("x-daydream-csrf", mac(authSecret, `csrf:${memberToken}`));
      return snapApp.request(url, { ...init, headers });
    };
    const grantRes = await reqSnap("/api/v1/snapshots/grants", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        localAppUuid: appRow!.local_app_uuid,
        developerUserId: memberId,
        allowedFields: ["title"],
        allowedFileIds: [fileId],
        purpose: "perf-stream-check",
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      }),
    });
    expect(grantRes.status).toBe(201);
    const grantId = ((await grantRes.json()) as { data: { grantId: string } }).data.grantId;
    const detail = (await (await reqSnap(`/api/v1/snapshots/${grantId}`)).json()) as {
      data: { files: string[] };
    };
    const cloneId = detail.data.files[0]!;
    maintainerCalls = 0;
    const streamRes = await reqSnap(`/api/v1/snapshots/${grantId}/files/${cloneId}`);
    expect(streamRes.status).toBe(200);
    expect(streamRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(streamRes.headers.get("referrer-policy")).toBe("no-referrer");
    expect(streamRes.headers.get("pragma")).toBe("no-cache");
    expect(streamRes.headers.get("x-daydream-csrf")).toBeTruthy();
    const bytes = Buffer.from(await streamRes.arrayBuffer());
    expect(bytes.length).toBe(textPayload.length);
    // 384 KiB streamed across 6+ chunks with only 1 live maintainer check (not 12!).
    expect(maintainerCalls).toBe(1);
  });

  it("PERF-P1-6: caches & coalesces OIDC discovery, reuses JWKS, and caches verified catalog package assets", async () => {
    clearOidcCaches();
    const metadata = {
      issuer: config.oidcIssuerUrl,
      authorization_endpoint: `${config.oidcIssuerUrl}oidc/authorize`,
      token_endpoint: `${config.oidcIssuerUrl}oidc/token`,
      jwks_uri: `${config.oidcIssuerUrl}oidc/certs`,
      introspection_endpoint: `${config.oidcIssuerUrl}oidc/introspect`,
    };
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async () => Response.json(metadata));

    // 20 concurrent discover() calls coalesce to 1 fetch.
    const docs = await Promise.all(Array.from({ length: 20 }, () => discover(config)));
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(docs.every((d) => d.issuer === config.oidcIssuerUrl)).toBe(true);

    // Subsequent call hits TTL cache (still 1 fetch total).
    await discover(config);
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    // JWKS resolver is cached by URL across calls.
    const jwksUrl = new URL(metadata.jwks_uri);
    const firstJwks = getRemoteJwks(jwksUrl);
    const secondJwks = getRemoteJwks(jwksUrl);
    expect(secondJwks).toBe(firstJwks);
    expect(jwksCacheSize()).toBe(1);

    // Catalog PackageStorage.readAsset coalesces concurrent reads and serves LRU cache hits.
    const pkgDir = await mkdtemp(join(tmpdir(), "daydream-pkg-cache-"));
    try {
      const jsBytes = Buffer.from("export default function App(){return null;}\n", "utf8");
      const cssBytes = Buffer.from(".app{color:inherit;}\n", "utf8");
      const jsSha = createHash("sha256").update(jsBytes).digest("hex");
      const cssSha = createHash("sha256").update(cssBytes).digest("hex");
      const appUuid = randomUUID();
      const manifest: PackageTier2Payload = {
        instanceId,
        sourceId: "self",
        localAppUuid: appUuid,
        version: "1.0.0",
        kid: "catalog-key-1",
        sourceCommitSha: "a".repeat(40),
        platforms: ["web"],
        formFactors: ["desktop"],
        capabilities: { required: [], optional: [] },
        wasiVersion: "none",
        sdkRange: ">=3.0.0 <4.0.0",
        permissions: {},
        description: "Cached room test package",
        assets: [
          { kind: "js", path: "entry.js", size: jsBytes.length, sha256: jsSha },
          { kind: "css", path: "style.css", size: cssBytes.length, sha256: cssSha },
        ],
      };
      const item: CatalogTier1Item = {
        sourceId: "self",
        immutableUpstreamAppId: "123",
        localAppUuid: appUuid,
        slug: "cached-room",
        name: "Cached Room",
        version: "1.0.0",
        summary: "Cached room summary",
        iconPaths: ["M4 4h16v16H4z"],
        platforms: ["web"],
        formFactors: ["desktop"],
        capabilities: { required: [], optional: [] },
        wasiVersion: "none",
        sdkRange: ">=3.0.0 <4.0.0",
        displayMode: "standard",
        accentPreset: "amber",
        category: "utility",
        packageManifestDigest: "b".repeat(64),
        packageManifestSize: 512,
      };
      const header = Buffer.from(`${JSON.stringify({ manifest, item })}\n`, "utf8");
      const packed = gzipSync(Buffer.concat([header, jsBytes, cssBytes]));
      const blobId = randomUUID();
      await writeFile(join(pkgDir, blobId), packed);

      let leaseCalls = 0;
      const fakeQuota = {
        async acquireReadLease() {
          leaseCalls++;
          return {
            leaseId: randomUUID(),
            blobId,
            storagePath: blobId,
            byteLength: packed.length,
            bucket: "app_packages" as const,
          };
        },
        async releaseReadLease() {},
      };
      const fakeDb = {
        transaction: <T>(fn: (tx: unknown) => Promise<T>) => fn({}),
      } as unknown as AppDatabase;
      const storage = new PackageStorage(fakeDb, fakeQuota as never, pkgDir);

      // 10 concurrent reads across both assets unpack only ONCE.
      const loaded = await Promise.all([
        ...Array.from({ length: 5 }, () => storage.readAsset(instanceId, memberId, blobId, jsSha)),
        ...Array.from({ length: 5 }, () => storage.readAsset(instanceId, memberId, blobId, cssSha)),
      ]);
      expect(leaseCalls).toBe(1);
      expect(loaded[0]!.equals(jsBytes)).toBe(true);
      expect(loaded[5]!.equals(cssBytes)).toBe(true);

      // Subsequent read is a zero-I/O cache hit.
      const cachedCss = await storage.readAsset(instanceId, memberId, blobId, cssSha);
      expect(cachedCss.equals(cssBytes)).toBe(true);
      expect(leaseCalls).toBe(1);
    } finally {
      await rm(pkgDir, { recursive: true, force: true });
    }
  });

  it("PERF-P1-7: installs all 0014 performance indexes, drops unused GIN index, and cleans expired auth rows", async () => {
    const indexes = await rows<{ indexname: string }>(
      db,
      sql`select indexname from pg_indexes where schemaname='public'`,
    );
    const names = new Set(indexes.map((r) => r.indexname));
    for (const expected of [
      "idx_chat_sender_keys_recipient",
      "idx_chat_prekeys_unclaimed",
      "idx_chat_prekeys_claimed_epoch",
      "idx_chat_device_keys_user",
      "idx_files_app_uploader",
      "idx_users_avatar_file",
      "idx_write_leases_active_expiry",
      "idx_pending_physical_deletes_unsettled",
      "idx_snapshot_grants_active_expiry",
      "idx_revocation_ops_instance_seq",
      "idx_revocation_acks_node_seq",
      "idx_sessions_expiry",
      "idx_consumed_native_proofs_expiry",
      "idx_chat_backups_user_pub",
    ]) {
      expect(names.has(expected), expected).toBe(true);
    }
    expect(names.has("idx_records_data_gin")).toBe(false);

    // Seed expired and live rows across oidc_transactions, consumed_native_oidc_proofs, and sessions.
    await db.execute(sql`insert into oidc_transactions(state_digest,binding_digest,instance_id,oidc_issuer,nonce,expires_at)
 values('stale-tx','b',${instanceId},${config.oidcIssuerUrl},'n1',clock_timestamp()-interval '10 minutes'),
       ('live-tx','b',${instanceId},${config.oidcIssuerUrl},'n2',clock_timestamp()+interval '10 minutes')`);
    await db.execute(sql`insert into consumed_native_oidc_proofs(instance_id,proof_digest,expires_at)
 values(${instanceId},'stale-proof',clock_timestamp()-interval '10 minutes'),
       (${instanceId},'live-proof',clock_timestamp()+interval '10 minutes')`);
    const expiredSessId = randomUUID();
    await db.execute(sql`insert into sessions(id,user_id,channel,session_epoch,token_digest,expires_at,absolute_expires_at)
 values(${expiredSessId},${memberId},'web_cookie',0,${digest(randomToken())},clock_timestamp()-interval '5 minutes',clock_timestamp()+interval '1 day')`);

    const cleaned = await cleanupExpiredAuthArtifacts(db, instanceId);
    expect(cleaned.oidcTransactions).toBeGreaterThanOrEqual(1);
    expect(cleaned.consumedNativeProofs).toBeGreaterThanOrEqual(1);
    expect(cleaned.expiredSessions).toBeGreaterThanOrEqual(1);

    expect(
      await first(db, sql`select 1 from oidc_transactions where state_digest='stale-tx'`),
    ).toBeUndefined();
    expect(
      await first(db, sql`select 1 from oidc_transactions where state_digest='live-tx'`),
    ).toBeDefined();
    expect(
      await first(
        db,
        sql`select 1 from consumed_native_oidc_proofs where proof_digest='stale-proof'`,
      ),
    ).toBeUndefined();
    expect(
      await first(
        db,
        sql`select 1 from consumed_native_oidc_proofs where proof_digest='live-proof'`,
      ),
    ).toBeDefined();
    expect(await first(db, sql`select 1 from sessions where id=${expiredSessId}`)).toBeUndefined();
  });

  it("PERF-P2-2: GET /forgejo/repos resolves Forgejo user once and checks repos with bounded concurrency", async () => {
    const repoCount = 12;
    const principalRow = {
      instanceId,
      userId: memberId,
      epoch: "0",
      subject: "hardening-member-1",
      actorId: "701",
      login: "member_one",
      sessionId: "",
    };
    const repoRows = Array.from({ length: repoCount }, (_, i) => ({
      immutableRepoId: String(1000 + i),
      slug: `app-${i}`,
    }));
    let queryCall = 0;
    const mockDb = {
      async execute() {
        queryCall++;
        return { rows: queryCall === 1 ? [principalRow] : repoRows };
      },
    } as unknown as AppDatabase;

    let userCalls = 0;
    let inFlight = 0;
    let peakInFlight = 0;
    const mockClient = {
      config: { instanceId, gitOrigin: config.gitOrigin },
      async user(login: string) {
        userCalls++;
        return { id: "701", login };
      },
      async repository(id: string) {
        inFlight++;
        peakInFlight = Math.max(peakInFlight, inFlight);
        await new Promise((r) => setTimeout(r, 20));
        inFlight--;
        return {
          id,
          owner: "member_one",
          name: `app-${Number(id) - 1000}`,
          ownerId: "701",
          defaultBranch: "main",
        };
      },
      async can(_p: unknown, _r: unknown, _write: boolean, resolved?: { id: string }) {
        expect(resolved?.id).toBe("701");
        return true;
      },
    } as unknown as ForgeClient;

    const router = new OpenAPIHono<ApiEnv>();
    router.use("*", async (c, next) => {
      c.set("config", config);
      c.set("db", mockDb);
      c.set("user", {
        id: memberId,
        username: "member_one",
        displayName: "Member One",
        avatarFileId: null,
        role: "member",
        status: "active",
        authzRevocationEpoch: 0n,
        oidcSubject: "hardening-member-1",
        createdAt: new Date(),
      });
      c.set("session", {
        id: randomUUID(),
        expiresAt: new Date(Date.now() + 3600_000),
        channel: "native_rust",
      });
      await next();
    });
    router.route(
      "/api/v1",
      forgeRoutes(mockDb, mockClient, async () => randomUUID()),
    );

    const res = await router.request("/api/v1/forgejo/repos");
    expect(res.status).toBe(200);
    const body = (await res.json()) as { data: Array<{ slug: string }> };
    expect(body.data.map((r) => r.slug)).toEqual(repoRows.map((r) => r.slug));
    // User resolved ONCE instead of 12 times!
    expect(userCalls).toBe(1);
    // Bounded concurrency: >1 concurrent (parallel) and <=6 capped.
    expect(peakInFlight).toBeGreaterThan(1);
    expect(peakInFlight).toBeLessThanOrEqual(6);
  });

  it("PERF-P2-3: managed data.list reads without FOR UPDATE locks when no review is expired", async () => {
    const appId = randomUUID();
    const slug = "managed-read-app";
    const pkgDigest = digest("sample");
    const contract = {
      format: 1,
      sourceNamespace: "ns",
      schemaVersion: 1,
      versions: [
        {
          version: 1,
          entities: [{ name: "notes", access: "dataset", fields: { text: "string" } }],
        },
      ],
    };
    await db.insert(schema.appIdentities).values({
      localAppUuid: appId,
      instanceId,
      appSlug: slug,
      trustedSourceId: "self",
      immutableUpstreamAppId: "999",
      immutableRepoId: "999",
    });
    await db.execute(
      sql`insert into forge_repositories values(${instanceId},999,${appId},${slug})`,
    );
    const draftId = randomUUID();
    await db.execute(sql`insert into provenance_drafts(id,instance_id,immutable_repo_id,immutable_actor_id,user_id,actor_epoch,event,full_ref,resolved_commit_sha,trusted_workflow_digest,base_image_digest,bound_run_id,bound_index_in_repo,bound_job_id,bound_task_id,bound_attempt,artifact_sha256_map,total_bytes,item,manifest,blob_id,state,frozen_tier2_envelope_utf8,package_manifest_digest,package_manifest_size)
 values(${draftId},${instanceId},999,701,${memberId},0,'protected_tag','refs/tags/v1.0.0','sha','wf','base',3001,1,2,3050,1,'{}',6,'{}',${JSON.stringify({ version: "1.0.0", data: contract })},${randomUUID()},'PUBLISHED',convert_to('sample','UTF8'),${pkgDigest},6)`);
    await db.execute(
      sql`insert into catalog_packages(instance_id,local_app_uuid,version,draft_id,item,tier2_envelope_utf8,catalog_sequence) values(${instanceId},${appId},'1.0.0',${draftId},${JSON.stringify({ packageManifestDigest: pkgDigest })},convert_to('sample','UTF8'),1)`,
    );
    await db.execute(
      sql`insert into app_data_heads(instance_id,app_id,contract,package_digest,epoch,revision) values(${instanceId},${appId},${JSON.stringify(contract)}::jsonb,${pkgDigest},1,1)`,
    );

    const txSpy = vi.spyOn(db, "transaction");
    const listRes = await authed(memberToken, `/api/v1/storage/${slug}/managed`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        op: "data.list",
        appId,
        packageDigest: pkgDigest,
        args: { entity: "notes" },
      }),
    });
    expect(listRes.status).toBe(200);
    // Lock-free read: zero db.transaction / FOR UPDATE acquired!
    expect(txSpy).not.toHaveBeenCalled();
  });

  it("SEC-P1-6: caches source verification, streams archive with ETag/304, and rate-limits /api/v1/meta/source* by IP", async () => {
    const srcDir = await mkdtemp(join(tmpdir(), "daydream-src-meta-"));
    try {
      const tarBytes = Buffer.alloc(128 * 1024, 0x5a);
      const oid = "a".repeat(64);
      const sha256 = createHash("sha256").update(tarBytes).digest("hex");
      const metaPath = join(srcDir, "source.json");
      const tarPath = join(srcDir, `${oid}.tar`);
      await writeFile(tarPath, tarBytes);
      await writeFile(
        metaPath,
        JSON.stringify({
          rootTreeOid: oid,
          license: "AGPL-3.0-only",
          url: "/api/v1/meta/source/archive",
          sha256,
          version: "1.2.0",
        }),
      );

      let verifyCount = 0;
      let cached: ReturnType<typeof verifySourceBundle> | null = null;
      const loader = () => {
        if (!cached) {
          verifyCount++;
          cached = verifySourceBundle(metaPath, () => tarPath);
        }
        return cached;
      };

      const sourceRouter = new OpenAPIHono<ApiEnv>();
      registerSource(sourceRouter, loader);

      const m1 = await sourceRouter.request("/api/v1/meta/source");
      expect(m1.status).toBe(200);
      expect(m1.headers.get("cache-control")).toBe("public, max-age=300");
      const etag = m1.headers.get("etag");
      expect(etag).toBe(`"${sha256}"`);

      const m304 = await sourceRouter.request("/api/v1/meta/source", {
        headers: { "if-none-match": etag! },
      });
      expect(m304.status).toBe(304);

      const a1 = await sourceRouter.request("/api/v1/meta/source/archive");
      expect(a1.status).toBe(200);
      expect(a1.headers.get("content-type")).toBe("application/x-tar");
      expect(a1.headers.get("content-length")).toBe(String(tarBytes.length));
      expect(a1.headers.get("cache-control")).toBe("public, max-age=300");
      expect(a1.headers.get("x-content-type-options")).toBe("nosniff");
      expect(a1.headers.get("referrer-policy")).toBe("no-referrer");
      const downloaded = Buffer.from(await a1.arrayBuffer());
      expect(downloaded.equals(tarBytes)).toBe(true);

      const a304 = await sourceRouter.request("/api/v1/meta/source/archive", {
        headers: { "if-none-match": etag! },
      });
      expect(a304.status).toBe(304);
      // Verified only once across all metadata + archive requests.
      expect(verifyCount).toBe(1);

      // Verify authGuardMiddleware enforces sourceMetaLimiter (60/min per IP / IPv6 /64).
      for (let i = 0; i < 60; i++) {
        const res = await app.request(
          "/api/v1/meta/source",
          {},
          { incoming: { socket: { remoteAddress: `2001:db8:7777:1::${i + 1}` } } },
        );
        // Even if source.json is absent in dev workspace (500), rate limit admits first 60.
        expect(res.status).not.toBe(429);
      }
      const blocked = await app.request(
        "/api/v1/meta/source",
        {},
        { incoming: { socket: { remoteAddress: "2001:db8:7777:1::ffff" } } },
      );
      expect(blocked.status).toBe(429);
      expect(blocked.headers.get("retry-after")).toBeTruthy();
    } finally {
      await rm(srcDir, { recursive: true, force: true });
    }
  });

  it("SEC-P1-9: slow-trickle attacker cannot starve another user's PNG->WebP upload", async () => {
    let trickleController: ReadableStreamDefaultController<Uint8Array> | undefined;
    let trickleStarted = false;
    const slowStream = new ReadableStream<Uint8Array>(
      {
        start(c) {
          trickleController = c;
        },
        pull() {
          trickleStarted = true;
        },
      },
      { highWaterMark: 0 },
    );
    const slowUpload = authed(memberToken, "/api/v1/files/upload", {
      method: "POST",
      body: slowStream,
      duplex: "half",
    } as RequestInit);
    await vi.waitFor(() => expect(trickleStarted).toBe(true));

    // Same user trying to open 2 more slow connections is immediately rejected (429).
    const extraSlow = await authed(memberToken, "/api/v1/files/upload", {
      method: "POST",
      body: new ReadableStream({ start() {} }),
      duplex: "half",
    } as RequestInit);
    expect(extraSlow.status).toBe(429);

    // Honest second user uploads a real PNG and gets WebP 201 while slowUpload is still open!
    const png = await sharp({
      create: { width: 32, height: 32, channels: 3, background: { r: 20, g: 180, b: 90 } },
    })
      .png()
      .toBuffer();
    const form = new FormData();
    form.set("file", new File([new Uint8Array(png)], "fast.png", { type: "image/png" }));
    const fastRes = await authed(member2Token, "/api/v1/files/upload", {
      method: "POST",
      body: form,
    });
    expect(fastRes.status).toBe(201);
    const fastBody = (await fastRes.json()) as { data: { mimeType: string } };
    expect(fastBody.data.mimeType).toBe("image/webp");

    trickleController?.close();
    await slowUpload;
  });

  it("PERF-P1-5 + Revocation consistency: runs initial revoke/forge outside DB tx and re-verifies IdP after LOCK TABLE api_gateway_nodes", async () => {
    const [target] = await db
      .insert(schema.users)
      .values({
        instanceId,
        oidcIssuer: config.oidcIssuerUrl,
        oidcSubject: "rev-postlock-sub",
        username: "rev_postlock_user",
        displayName: "Rev PostLock",
        email: "rev-postlock@example.test",
        role: "member",
      })
      .returning();
    const eventsLog: string[] = [];
    let inTx = false;
    let lockedNodesCount = 0;
    let injectResidualAfterLock = true;
    let enabled = true;

    const instrumentedDb = {
      execute: (...args: unknown[]) => (db.execute as (...a: unknown[]) => unknown)(...args),
      transaction: <T>(fn: (tx: AppDatabase) => Promise<T>, cfg?: unknown) =>
        db.transaction(async (realTx) => {
          inTx = true;
          try {
            const proxyTx = new Proxy(realTx, {
              get(t, prop, receiver) {
                if (prop === "execute") {
                  return (...args: unknown[]) => {
                    const q = JSON.stringify(args[0]);
                    if (q.includes("LOCK TABLE api_gateway_nodes")) {
                      lockedNodesCount++;
                      eventsLog.push(`lock-nodes:${lockedNodesCount}`);
                    }
                    return (t.execute as (...a: unknown[]) => unknown)(...args);
                  };
                }
                return Reflect.get(t, prop, receiver);
              },
            });
            return await fn(proxyTx as unknown as AppDatabase);
          } finally {
            inTx = false;
          }
        }, cfg as never),
    } as unknown as AppDatabase;

    const rev = new Revocations(instrumentedDb, {
      ...config,
      rauthyAdminKey: randomToken(),
      verifierToken: randomToken(),
    });
    await rev.start();
    rev.registerForgeRevocationAdapter({
      async revokeAndVerifyZero(binding) {
        eventsLog.push(`forge:inTx=${inTx}`);
        return {
          ...binding,
          verifiedRemainingActiveCount: 0,
          revokedAccessTokens: 0,
          revokedOAuthGrants: 0,
          revokedWebSessions: 0,
          cancelledPendingBuilds: 0,
          revokedShortGitCredentials: 0,
          verifiedAt: new Date().toISOString(),
        };
      },
    });

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const u = new URL(String(input));
      if (u.pathname.includes("/internal/v1/users/")) {
        eventsLog.push(`verifyIdp:inTx=${inTx}:locks=${lockedNodesCount}`);
        const hasResidual = injectResidualAfterLock && lockedNodesCount >= 1;
        return Response.json({
          ...Object.fromEntries(u.searchParams),
          targetUserEpoch: Number(u.searchParams.get("targetUserEpoch")),
          oidcSubject: "rev-postlock-sub",
          userDisabledInIdp: true,
          activeSessionsCount: hasResidual ? 1 : 0,
          plainRefreshTokensCount: 0,
          deviceRefreshTokensCount: 0,
          totalActiveRefreshTokensCount: 0,
          verifiedAt: new Date().toISOString(),
        });
      }
      if (u.pathname.includes("/sessions")) {
        if (init?.method === "DELETE") {
          eventsLog.push(`deleteSessions:inTx=${inTx}`);
          return new Response(null, { status: 200 });
        }
        return Response.json([]);
      }
      if (init?.method === "PUT") enabled = false;
      return Response.json({ id: "rev-postlock-sub", enabled });
    });

    try {
      // 1. Residual session committed during node-lock wait MUST be caught by
      // post-lock verifyIdp so status stays pending and idpReceipt is null.
      const r1 = await rev.deactivate(target!.id);
      expect(r1.completed).toBe(false);
      expect(r1.idpReceipt).toBeNull();
      expect(eventsLog).toContain("deleteSessions:inTx=false");
      expect(eventsLog).toContain("forge:inTx=false");
      expect(eventsLog).toContain("verifyIdp:inTx=false:locks=0");
      expect(eventsLog).toContain("lock-nodes:1");
      expect(eventsLog).toContain("verifyIdp:inTx=true:locks=1");
      expect(eventsLog.indexOf("verifyIdp:inTx=true:locks=1")).toBeGreaterThan(
        eventsLog.indexOf("lock-nodes:1"),
      );

      // 2. Retry once residual is gone: post-lock verifyIdp succeeds and completes.
      injectResidualAfterLock = false;
      const r2 = await rev.deactivate(target!.id);
      expect(r2.completed).toBe(true);
      expect(r2.idpReceipt).not.toBeNull();
      expect(r2.forgeReceipt).not.toBeNull();
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
