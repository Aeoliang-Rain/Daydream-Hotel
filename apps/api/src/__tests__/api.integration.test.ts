import { createHash, generateKeyPairSync, sign } from "node:crypto";
import {
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rename,
  rm,
  rmdir,
  unlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import type {
  ActivityEventDto,
  CollectionRecordDto,
  CommentDto,
  CurrentUserDto,
  InviteCodeDto,
  KvValueDto,
  LobbyMetaDto,
  ReactionSummaryDto,
  SocialSummaryDto,
  UploadedFileDto,
} from "@daydream/contracts";
import { eq } from "drizzle-orm";
import pg from "pg";
import sharp from "sharp";
import { vi } from "vitest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { apiFetch, configureDaydreamSdk } from "../../../../packages/sdk/dist/client.js";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { type DatabaseHandle, createDatabase, ensureBootstrapAdmin } from "../db/index.js";
import * as schema from "../db/schema/index.js";
import { hashPasswordArgon2id } from "../lib/crypto.js";
import { UploadAdmissionGate } from "../modules/files/index.js";
import { sweepIncompleteSandboxClears } from "../modules/sandbox.js";

interface OkBox<T> {
  ok: boolean;
  data: T;
  meta?: {
    nextCursor: string | null;
    hasMore: boolean;
  };
}

interface ErrBox {
  ok: false;
  error: {
    code: string;
    message: string;
    details?: Record<string, unknown>;
  };
}

async function readJson<T>(res: Response): Promise<T> {
  return (await res.json()) as T;
}

/**
 * 构造符合 WebAuthn P-256 COSE 规范的最小化纯软件认证器，用于端到端验证 @simplewebauthn/server 注册与断言签名校验
 */
function buildSoftwarePasskeyFixtures(rpId: string, origin: string) {
  const { publicKey, privateKey } = generateKeyPairSync("ec", {
    namedCurve: "P-256",
  });
  const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
  const xBytes = Buffer.from(jwk.x, "base64url");
  const yBytes = Buffer.from(jwk.y, "base64url");
  const credentialIdBytes = Buffer.from(`daydream-${rpId}`, "utf8");
  const credentialIdB64Url = credentialIdBytes.toString("base64url");

  const coseKey = Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
    xBytes,
    Buffer.from([0x22, 0x58, 0x20]),
    yBytes,
  ]);

  function encodeAttestationObject(authData: Buffer): Buffer {
    const header = Buffer.from([
      0xa3,
      0x63,
      0x66,
      0x6d,
      0x74,
      0x64,
      0x6e,
      0x6f,
      0x6e,
      0x65,
      0x67,
      0x61,
      0x74,
      0x74,
      0x53,
      0x74,
      0x6d,
      0x74,
      0xa0,
      0x68,
      0x61,
      0x75,
      0x74,
      0x68,
      0x44,
      0x61,
      0x74,
      0x61,
      0x58,
      authData.length,
    ]);
    return Buffer.concat([header, authData]);
  }

  function createRegistrationResponse(challenge: string) {
    const rpIdHash = createHash("sha256").update(rpId, "utf8").digest();
    const flags = Buffer.from([0x45]);
    const signCount = Buffer.alloc(4);
    signCount.writeUInt32BE(1, 0);
    const aaguid = Buffer.alloc(16, 0);
    const credLen = Buffer.alloc(2);
    credLen.writeUInt16BE(credentialIdBytes.length, 0);

    const authData = Buffer.concat([
      rpIdHash,
      flags,
      signCount,
      aaguid,
      credLen,
      credentialIdBytes,
      coseKey,
    ]);

    const clientDataJSON = Buffer.from(
      JSON.stringify({
        type: "webauthn.create",
        challenge,
        origin,
        crossOrigin: false,
      }),
      "utf8",
    ).toString("base64url");

    const attestationObject = encodeAttestationObject(authData).toString("base64url");

    return {
      id: credentialIdB64Url,
      rawId: credentialIdB64Url,
      type: "public-key",
      clientExtensionResults: {},
      authenticatorAttachment: "platform",
      response: {
        clientDataJSON,
        attestationObject,
        transports: ["internal"],
      },
    };
  }

  function createAuthenticationResponse(challenge: string) {
    const rpIdHash = createHash("sha256").update(rpId, "utf8").digest();
    const flags = Buffer.from([0x05]);
    const signCount = Buffer.alloc(4);
    signCount.writeUInt32BE(2, 0);
    const authData = Buffer.concat([rpIdHash, flags, signCount]);

    const clientDataBuf = Buffer.from(
      JSON.stringify({
        type: "webauthn.get",
        challenge,
        origin,
        crossOrigin: false,
      }),
      "utf8",
    );
    const clientDataHash = createHash("sha256").update(clientDataBuf).digest();
    const signedPayload = Buffer.concat([authData, clientDataHash]);
    const derSignature = sign("sha256", signedPayload, privateKey);

    return {
      id: credentialIdB64Url,
      rawId: credentialIdB64Url,
      type: "public-key",
      clientExtensionResults: {},
      authenticatorAttachment: "platform",
      response: {
        authenticatorData: authData.toString("base64url"),
        clientDataJSON: clientDataBuf.toString("base64url"),
        signature: derSignature.toString("base64url"),
      },
    };
  }

  return {
    credentialIdB64Url,
    createRegistrationResponse,
    createAuthenticationResponse,
  };
}

function challengeCookie(res: Response) {
  const cookie = res.headers
    .getSetCookie()
    .find((value) => value.startsWith("better-auth.better-auth-passkey="));
  if (!cookie) throw new Error("Missing WebAuthn challenge cookie");
  return cookie.split(";")[0]!;
}

function extractSessionCookie(res: Response): string {
  const raw = res.headers.get("set-cookie") ?? "";
  const match = raw.match(/dh_session=([^;]+)/);
  if (!match?.[1]) {
    throw new Error("Missing session cookie");
  }
  return `dh_session=${match[1]}`;
}

describe("Daydream Hotel API & PostgreSQL 17 Full Integration Suite", () => {
  let uploadTmpDir: string;
  let dbHandle: DatabaseHandle;
  let app: ReturnType<typeof createApp>;
  let adminCookie = "";
  let adminUserId = "";
  let memberCookie = "";
  let memberUserId = "";

  const testOrigin = "http://localhost:5173";
  const fromApp = (url: string | Request, init?: RequestInit) => {
    const headers = new Headers(
      init?.headers ?? (url instanceof Request ? url.headers : undefined),
    );
    if (!headers.has("origin")) headers.set("origin", testOrigin);
    if (url instanceof Request) {
      if (!url.headers.has("origin")) url.headers.set("origin", testOrigin);
      return app.request(url);
    }
    return app.request(url, { ...init, headers });
  };
  const testRpId = "localhost";

  beforeAll(async () => {
    uploadTmpDir = await mkdtemp(join(tmpdir(), "daydream-uploads-test-"));
    const dbUrl = process.env.TEST_DATABASE_URL ?? "pglite://memory";
    const config = loadConfig({
      appOrigin: testOrigin,
      appRpId: testRpId,
      databaseUrl: dbUrl,
      authSecret: "integration-test-high-entropy-secret-32-bytes",
      bootstrapAdminUsername: "admin",
      bootstrapAdminPassword: "InitialAdminPassword123!",
      uploadDir: uploadTmpDir,
      maxUploadSizeMb: 5,
      isProduction: false,
    });

    dbHandle = createDatabase(config.databaseUrl);
    await dbHandle.migrate();
    await ensureBootstrapAdmin(dbHandle.db, config);
    app = createApp({ db: dbHandle.db, config });
  });

  afterAll(async () => {
    await dbHandle?.close();
    if (uploadTmpDir) {
      await rm(uploadTmpDir, { recursive: true, force: true });
    }
  });

  it("1. enforces pure internal default-deny security boundary & whitelist", async () => {
    const healthRes = await fromApp("/api/v1/health");
    expect(healthRes.status).toBe(200);
    expect(await readJson<{ status: string }>(healthRes)).toEqual({ status: "ok" });

    for (const protectedPath of [
      "/api/v1/auth/me",
      "/api/v1/members",
      "/api/v1/miniapps/lobby-meta",
      "/api/openapi.json",
      "/api/docs",
      "/api/v1/files/00000000-0000-4000-8000-000000000001",
      "/api/v1/auth/passkey/generate-register-options",
    ]) {
      const res = await fromApp(protectedPath);
      expect(res.status, `Expected 401 on ${protectedPath}`).toBe(401);
      const body = await readJson<ErrBox>(res);
      expect(body.ok).toBe(false);
      expect(body.error.code).toBe("AUTH_REQUIRED");
    }

    const getAuthOpt = await fromApp("/api/v1/auth/passkey/generate-authenticate-options");
    expect(getAuthOpt.status).toBe(200);
    const getAuthBody = await readJson<OkBox<{ challenge: string }>>(getAuthOpt);
    expect(getAuthBody.ok).toBe(true);
    expect(typeof getAuthBody.data.challenge).toBe("string");

    const postAuthOpt = await fromApp("/api/v1/auth/passkey/generate-authenticate-options", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "admin" }),
    });
    expect(postAuthOpt.status).toBe(200);
  });

  it("2. unifies Argon2id login, invite transactionality, password change, Bearer auth, CSRF check & full Passkey WebAuthn flow", async () => {
    const loginRes = await fromApp("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: testOrigin },
      body: JSON.stringify({
        username: "admin",
        password: "InitialAdminPassword123!",
      }),
    });
    expect(loginRes.status).toBe(200);
    adminCookie = extractSessionCookie(loginRes);
    const loginBody = await readJson<OkBox<CurrentUserDto>>(loginRes);
    expect(loginBody.ok).toBe(true);
    expect(loginBody.data.role).toBe("admin");
    adminUserId = loginBody.data.id;

    const csrfRes = await fromApp("/api/v1/invites", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        Origin: "https://evil-attacker.example.com",
      },
      body: JSON.stringify({ maxUses: 1, expiresInHours: 24 }),
    });
    expect(csrfRes.status).toBe(403);

    const invRes = await fromApp("/api/v1/invites", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        Origin: testOrigin,
      },
      body: JSON.stringify({ maxUses: 1, expiresInHours: 24, note: "成员甲专属邀请" }),
    });
    expect(invRes.status).toBe(201);
    const inviteCode = (await readJson<OkBox<InviteCodeDto>>(invRes)).data.code;

    const regRes = await fromApp("/api/v1/auth/register-with-invite", {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: testOrigin },
      body: JSON.stringify({
        inviteCode,
        username: "member_alpha",
        displayName: "成员甲",
        password: "AlphaPassword123!",
      }),
    });
    expect(regRes.status).toBe(201);
    memberCookie = extractSessionCookie(regRes);
    const regBody = await readJson<OkBox<CurrentUserDto>>(regRes);
    memberUserId = regBody.data.id;
    expect(regBody.data.role).toBe("member");

    const exhaustedRes = await fromApp("/api/v1/auth/register-with-invite", {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: testOrigin },
      body: JSON.stringify({
        inviteCode,
        username: "member_beta",
        displayName: "成员乙",
        password: "BetaPassword123!",
      }),
    });
    expect(exhaustedRes.status).toBe(403);
    expect((await readJson<ErrBox>(exhaustedRes)).error.code).toBe("INVITE_INVALID");

    const memberCreateInv = await fromApp("/api/v1/invites", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: memberCookie },
      body: JSON.stringify({ maxUses: 2, expiresInHours: 24 }),
    });
    expect(memberCreateInv.status).toBe(403);

    const changePwRes = await fromApp("/api/v1/members/me", {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: memberCookie },
      body: JSON.stringify({
        currentPassword: "AlphaPassword123!",
        newPassword: "AlphaNewPassword456!",
      }),
    });
    expect(changePwRes.status).toBe(200);

    const oldLoginRes = await fromApp("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "member_alpha", password: "AlphaPassword123!" }),
    });
    expect(oldLoginRes.status).toBe(401);

    const newLoginRes = await fromApp("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "member_alpha", password: "AlphaNewPassword456!" }),
    });
    expect(newLoginRes.status).toBe(200);
    memberCookie = extractSessionCookie(newLoginRes);

    const bearerRaw = memberCookie.slice("dh_session=".length);
    const bearerMeRes = await fromApp("/api/v1/auth/me", {
      headers: { Authorization: `Bearer ${bearerRaw}` },
    });
    expect(bearerMeRes.status).toBe(200);
    expect((await readJson<OkBox<CurrentUserDto>>(bearerMeRes)).data.id).toBe(memberUserId);

    const fiveDaysFromNow = new Date(Date.now() + 5 * 24 * 3600 * 1000);
    await dbHandle.db
      .update(schema.sessions)
      .set({ expiresAt: fiveDaysFromNow })
      .where(eq(schema.sessions.userId, memberUserId));
    const slidingRes = await fromApp("/api/v1/auth/me", { headers: { Cookie: memberCookie } });
    expect(slidingRes.status).toBe(200);
    expect(slidingRes.headers.get("set-cookie")).toContain("dh_session=");

    const pkFixtures = buildSoftwarePasskeyFixtures(testRpId, testOrigin);

    const regOptRes = await fromApp("/api/v1/auth/passkey/generate-register-options", {
      headers: { Cookie: memberCookie },
    });
    expect(regOptRes.status).toBe(200);
    const regChallenge = (await readJson<OkBox<{ challenge: string }>>(regOptRes)).data.challenge;

    const verifyRegRes = await fromApp("/api/v1/auth/passkey/verify-registration", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: [memberCookie, challengeCookie(regOptRes)].join("; "),
      },
      body: JSON.stringify({
        name: "成员甲的 iPhone FaceID",
        response: pkFixtures.createRegistrationResponse(regChallenge),
      }),
    });
    expect(verifyRegRes.status).toBe(201);

    const authOptRes = await fromApp(
      "/api/v1/auth/passkey/generate-authenticate-options?username=member_alpha",
    );
    expect(authOptRes.status).toBe(200);
    const authChallenge = (await readJson<OkBox<{ challenge: string }>>(authOptRes)).data.challenge;

    const verifyAuthRes = await fromApp("/api/v1/auth/passkey/verify-authentication", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: challengeCookie(authOptRes) },
      body: JSON.stringify({
        response: pkFixtures.createAuthenticationResponse(authChallenge),
      }),
    });
    expect(verifyAuthRes.status).toBe(200);
    const pkLoginCookie = extractSessionCookie(verifyAuthRes);
    const verifyAuthBody = await readJson<OkBox<CurrentUserDto>>(verifyAuthRes);
    expect(verifyAuthBody.data.id).toBe(memberUserId);
    expect(verifyAuthBody.data.passkeys).toHaveLength(1);
    expect(pkLoginCookie).toContain("dh_session=");
  });

  it("preserves newer sandbox writes across competing clears, lost responses and expired receipts", async () => {
    const slug = "generation-recovery";
    const partition = async () => {
      const result = await fromApp(`/api/v1/sandbox/partitions/${slug}`, {
        method: "POST",
        headers: { Cookie: memberCookie },
      });
      expect(result.status).toBe(200);
      return (await readJson<OkBox<{ partitionKey: string; generation: number }>>(result)).data;
    };
    const first = await partition();
    const { partitionKey } = first;
    expect(first.generation).toBe(1);
    const headers = (gen: number) => ({
      Cookie: memberCookie,
      "X-Daydream-Caller-Scope": partitionKey,
      "X-Daydream-Sandbox-Gen": String(gen),
      "Content-Type": "application/json",
    });
    const clear = (gen: number, opId = crypto.randomUUID()) =>
      fromApp(`/api/v1/storage/sandbox/${slug}?expectedGeneration=${gen}&opId=${opId}`, {
        method: "DELETE",
        headers: headers(gen),
      });
    const kv = `/api/v1/storage/${partitionKey}/kv/keep`;
    const write = async (gen: number) => {
      const result = await fromApp(kv, {
        method: "PUT",
        headers: headers(gen),
        body: JSON.stringify({ value: gen }),
      });
      expect(result.status).toBe(200);
    };
    const check = async (gen: number) => {
      expect(await partition()).toMatchObject({ partitionKey, generation: gen, pendingDeletes: 0 });
      const result = await fromApp(kv, { headers: headers(gen) });
      expect(await result.json()).toMatchObject({ ok: true, data: { value: gen } });
    };
    const conflict = async (result: Response) => {
      expect(result.status).toBe(409);
      expect(await result.json()).toMatchObject({ ok: false, error: { code: "CONFLICT_VERSION" } });
    };
    const lost = crypto.randomUUID();
    // The first client loses the response after commit. The second still holds generation 1.
    expect((await clear(1, lost)).status).toBe(200);
    await write(2);
    await conflict(await clear(1));
    await check(2);
    expect(await (await clear(1, lost)).json()).toMatchObject({
      ok: true,
      data: { generation: 2, partitionKey },
    });
    await check(2);
    for (let gen = 2; gen <= 17; gen++) expect((await clear(gen)).status).toBe(200);
    await write(18);
    await conflict(await clear(1, lost));
    await check(18);
  }, 30000);

  it("separates complete identifiers, scopes, generations and replayable file receipts", async () => {
    const db = dbHandle.db;
    const slug = `${"s".repeat(48)}-one`;
    const other = `${"s".repeat(48)}-two`;
    const request = (
      path: string,
      method = "GET",
      headers: Record<string, string> = {},
      body?: unknown,
    ) =>
      Promise.resolve(
        fromApp(`/api/v1/${path}`, {
          method,
          headers: {
            Cookie: memberCookie,
            ...headers,
            ...(body && !(body instanceof FormData) ? { "Content-Type": "application/json" } : {}),
          },
          body: body instanceof FormData ? body : JSON.stringify(body),
        }),
      );
    const part = async (s: string, cookie = memberCookie) => {
      const res = await request(`sandbox/partitions/${s}`, "POST", { Cookie: cookie });
      expect(res.status).toBe(200);
      return (await readJson<OkBox<{ partitionKey: string; generation: number }>>(res)).data;
    };
    const a = await part(slug);
    const b = await part(other);
    const c = await part(slug, adminCookie);
    expect(await part(slug)).toEqual(a);
    expect(new Set([a.partitionKey, b.partitionKey, c.partitionKey]).size).toBe(3);
    const scope = (key: string, g = 1) => ({
      "X-Daydream-Caller-Scope": key,
      "X-Daydream-Sandbox-Gen": String(g),
    });
    const key = a.partitionKey;
    const headers = scope(key);
    expect(key).toMatch(/^sbx-[a-f0-9]{32}$/);
    const kva = `storage/${key}/kv/value`;
    const write = (h: Record<string, string>) => request(kva, "PUT", h, { value: 42 });
    for (const h of [
      {},
      { "X-Daydream-Caller-Scope": key },
      scope(key, 0),
      scope(b.partitionKey),
      { ...headers, Cookie: adminCookie },
    ] as Record<string, string>[]) {
      expect((await write(h)).status).toBe(403);
    }
    for (const name of ["sbx-old", `sbx-${"0".repeat(32)}`])
      expect((await request(`storage/${name}/kv/value`, "GET", scope(name))).status).toBe(403);
    expect((await write(headers)).status).toBe(200);
    const prefix = `social/apps/${key}`;
    const comment = await request(`${prefix}/comments`, "POST", headers, { content: "isolated" });
    expect(comment.status).toBe(201);
    const commentId = (await readJson<OkBox<CommentDto>>(comment)).data.id;
    expect((await request(`${prefix}/summary`, "GET", scope(b.partitionKey))).status).toBe(403);
    expect(
      (await request(`miniapps/${key}/favorite`, "POST", headers, { pinned: true })).status,
    ).toBe(403);
    expect(
      (await request("social/feed/announce", "POST", headers, { appSlug: key, summary: "test" }))
        .status,
    ).toBe(403);
    for (const endpoint of ["miniapps/lobby-meta", "social/feed"])
      expect(await (await request(endpoint)).text()).not.toContain(key);
    const upload = async (g = 1) => {
      const form = new FormData();
      form.append("appSlug", key);
      form.append("file", new File(["hello"], "note.txt", { type: "text/plain" }));
      return request("files/upload", "POST", scope(key, g), form);
    };
    const ids: string[] = [];
    for (let i = 0; i < 2; i++) {
      const r = await upload();
      expect(r.status).toBe(201);
      ids.push((await readJson<OkBox<UploadedFileDto>>(r)).data.id);
    }
    ids.sort();
    for (const h of [
      {},
      scope(b.partitionKey),
      { "X-Daydream-Caller-Scope": slug },
      { ...headers, Cookie: adminCookie },
    ] as Record<string, string>[]) {
      for (const method of ["GET", "DELETE"])
        expect((await request(`files/${ids[0]}`, method, h)).status).toBe(403);
      expect((await request(`social/comments/${commentId}`, "DELETE", h)).status).toBe(403);
    }
    expect((await request("members/me", "PATCH", {}, { avatarFileId: ids[0] })).status).toBe(403);
    const rows = await db.select().from(schema.files).where(eq(schema.files.appSlug, key));
    expect(rows.length).toBe(2);
    const paths = ids.map((id) => join(uploadTmpDir, rows.find((r) => r.id === id)!.storagePath));
    for (const path of paths) expect(await readFile(path, "utf8")).toBe("hello");
    const opId = crypto.randomUUID();
    const clearPath = `storage/sandbox/${slug}`;
    const clear = (g = 1, id = opId, h: Record<string, string> = scope(key, g), target = slug) =>
      request(`storage/sandbox/${target}?expectedGeneration=${g}&opId=${id}`, "DELETE", h);
    for (const q of ["", "?expectedGeneration=1", `?opId=${opId}`])
      expect((await request(clearPath + q, "DELETE", headers)).status).toBe(400);
    expect((await clear(1, crypto.randomUUID(), scope(key), "absent")).status).toBe(403);
    const absent = await clear(1, crypto.randomUUID(), scope("absent"), "absent");
    expect(await absent.json()).toMatchObject({
      data: { cleared: true, partitionKey: null, generation: 0, deletedFileIds: [] },
    });
    const blocked = paths[1]!;
    await rename(blocked, `${blocked}.saved`);
    await mkdir(blocked);
    expect((await clear()).status).toBe(500);
    await expect(readFile(paths[0]!)).rejects.toMatchObject({ code: "ENOENT" });
    expect(
      await db
        .select()
        .from(schema.sandboxPendingFileDeletes)
        .where(eq(schema.sandboxPendingFileDeletes.opId, opId)),
    ).toHaveLength(1);
    expect((await write(headers)).status).toBe(409);
    expect((await upload()).status).toBe(409);
    expect((await write(scope(key, 2))).status).toBe(200);
    const next = await upload(2);
    expect(next.status).toBe(201);
    await rmdir(blocked);
    await rename(`${blocked}.saved`, blocked);
    await sweepIncompleteSandboxClears(db, uploadTmpDir);
    await expect(readFile(blocked)).rejects.toMatchObject({ code: "ENOENT" });
    for (let i = 0; i < 2; i++) {
      const r = await clear();
      expect(r.status).toBe(200);
      expect((await readJson<OkBox<unknown>>(r)).data).toEqual({
        deletedFileIds: ids,
        cleared: true,
        partitionKey: key,
        generation: 2,
        targetSlug: slug,
      });
    }
    expect((await clear(1, crypto.randomUUID())).status).toBe(409);
    expect((await clear(1, opId, scope(b.partitionKey), other)).status).toBe(403);
    expect((await clear(1, opId, { ...scope(c.partitionKey), Cookie: adminCookie })).status).toBe(
      403,
    );
    expect((await request(kva, "GET", scope(key, 2))).status).toBe(200);
    expect(await db.select().from(schema.files).where(eq(schema.files.appSlug, key))).toHaveLength(
      1,
    );
    if (process.env.TEST_DATABASE_URL?.startsWith("postgres")) {
      const owner = new pg.Client({ connectionString: process.env.TEST_DATABASE_URL });
      await owner.connect();
      try {
        expect((await owner.query("SHOW server_version_num")).rows[0].server_version_num).toMatch(
          /^17/,
        );
        const shared = memberUserId.slice(0, 8) + crypto.randomUUID().slice(8);
        await owner.query(
          "INSERT INTO users(id,username,email,display_name) VALUES($1,'collision','collision@example.org','collision')",
          [shared],
        );
        await owner.query(
          "INSERT INTO miniapp_sandbox_partitions(partition_key,owner_user_id,target_slug) VALUES($1,$2,$3)",
          [`sbx-${crypto.randomUUID().replaceAll("-", "")}`, shared, slug],
        );
        expect(await part(slug)).toMatchObject({ partitionKey: key, generation: 2 });
        const wait = () =>
          expect
            .poll(async () =>
              Number(
                (
                  await owner.query(
                    "SELECT count(distinct pid) n FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))",
                  )
                ).rows[0].n,
              ),
            )
            .toBeGreaterThan(0);
        await owner.query("BEGIN");
        await owner.query(
          "SELECT * FROM miniapp_sandbox_partitions WHERE partition_key=$1 FOR SHARE",
          [key],
        );
        const clear2 = clear(2, crypto.randomUUID());
        await wait();
        await owner.query("UPDATE miniapp_kv SET version=version+1 WHERE app_slug=$1", [key]);
        await owner.query("COMMIT");
        expect((await clear2).status).toBe(200);
        const file = (await readJson<OkBox<UploadedFileDto>>(await upload(3))).data;
        await owner.query("BEGIN");
        await owner.query(
          "SELECT * FROM miniapp_sandbox_partitions WHERE partition_key=$1 FOR UPDATE",
          [key],
        );
        const early = clear(3, crypto.randomUUID());
        await wait();
        const late = [
          write(scope(key, 3)),
          upload(3),
          request(`files/${file.id}`, "DELETE", scope(key, 3)),
        ];
        await expect
          .poll(
            async () => {
              await owner.query("select pg_stat_clear_snapshot()");
              return Number(
                (
                  await owner.query(
                    "SELECT count(*) n FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%miniapp_sandbox_partitions%'",
                  )
                ).rows[0].n,
              );
            },
            { timeout: 5000 },
          )
          .toBeGreaterThanOrEqual(4);
        await owner.query("COMMIT");
        expect((await early).status).toBe(200);
        expect((await Promise.all(late)).map((r) => r.status)).toEqual([409, 409, 409]);
        expect(
          await db.select().from(schema.miniappKv).where(eq(schema.miniappKv.appSlug, key)),
        ).toHaveLength(0);
        expect(
          await db.select().from(schema.files).where(eq(schema.files.appSlug, key)),
        ).toHaveLength(0);
        for (const f of await readdir(uploadTmpDir))
          expect(await readdir(join(uploadTmpDir, f))).toEqual([]);
        for (let g = 4; g <= 20; g++)
          expect((await clear(g, crypto.randomUUID())).status).toBe(200);
        expect((await clear()).status).toBe(409);
        expect(
          await db
            .select()
            .from(schema.sandboxClearOperations)
            .where(eq(schema.sandboxClearOperations.partitionKey, key)),
        ).toHaveLength(16);
      } finally {
        await owner.end();
      }
    }
  }, 30000);
  it("3. enforces miniapp_kv UNIQUE NULLS NOT DISTINCT & concurrent expectedVersion=0 CAS", async () => {
    const missingRes = await fromApp("/api/v1/storage/sample-room-1/kv/announcement?scope=app", {
      headers: { Cookie: adminCookie },
    });
    expect(missingRes.status).toBe(200);
    expect(await readJson<OkBox<KvValueDto>>(missingRes)).toEqual({
      ok: true,
      data: { value: null, version: 0 },
    });

    const [resA, resB] = await Promise.all([
      fromApp("/api/v1/storage/sample-room-1/kv/announcement", {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: adminCookie },
        body: JSON.stringify({
          scope: "app",
          value: { banner: "已更新公告" },
          expectedVersion: 0,
        }),
      }),
      fromApp("/api/v1/storage/sample-room-1/kv/announcement", {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: memberCookie },
        body: JSON.stringify({
          scope: "app",
          value: { banner: "改到八点半出发" },
          expectedVersion: 0,
        }),
      }),
    ]);

    const statuses = [resA.status, resB.status].sort();
    expect(statuses).toEqual([200, 409]);

    const [userKv1, userKv2] = await Promise.all([
      fromApp("/api/v1/storage/sample-room-1/kv/diet-pref", {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: adminCookie },
        body: JSON.stringify({
          scope: "user",
          value: { spicy: "hot" },
          expectedVersion: 0,
        }),
      }),
      fromApp("/api/v1/storage/sample-room-1/kv/diet-pref", {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: memberCookie },
        body: JSON.stringify({
          scope: "user",
          value: { spicy: "none" },
          expectedVersion: 0,
        }),
      }),
    ]);
    expect(userKv1.status).toBe(200);
    expect(userKv2.status).toBe(200);

    const casOk = await fromApp("/api/v1/storage/sample-room-1/kv/announcement", {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: memberCookie },
      body: JSON.stringify({
        scope: "app",
        value: { banner: "最终定在潮汕牛肉火锅" },
        expectedVersion: 1,
      }),
    });
    expect(casOk.status).toBe(200);
    expect((await readJson<OkBox<KvValueDto>>(casOk)).data.version).toBe(2);

    const casStale = await fromApp("/api/v1/storage/sample-room-1/kv/announcement", {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: adminCookie },
      body: JSON.stringify({
        scope: "app",
        value: { banner: "旧版本覆盖尝试" },
        expectedVersion: 1,
      }),
    });
    expect(casStale.status).toBe(409);
    expect((await readJson<ErrBox>(casStale)).error.details?.currentVersion).toBe(2);
  });

  it("4. enforces owner_only ACL across shallow_merge & replace, JSONB @> GIN filter, 55-item ranking & identical-timestamp keyset pagination", async () => {
    const collabCreate = await fromApp("/api/v1/storage/sample-room-1/collections/dishes", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: adminCookie },
      body: JSON.stringify({
        data: { name: "潮汕牛肉火锅", category: "hotpot", weight: 2 },
      }),
    });
    expect(collabCreate.status).toBe(201);
    const collabId = (await readJson<OkBox<CollectionRecordDto>>(collabCreate)).data.id;

    const collabPatch = await fromApp(
      `/api/v1/storage/sample-room-1/collections/dishes/${collabId}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: memberCookie },
        body: JSON.stringify({
          patch: { weight: 5 },
          mode: "shallow_merge",
          expectedVersion: 1,
        }),
      },
    );
    expect(collabPatch.status).toBe(200);
    const patchedBody = await readJson<OkBox<CollectionRecordDto>>(collabPatch);
    expect(patchedBody.data.data).toEqual({
      name: "潮汕牛肉火锅",
      category: "hotpot",
      weight: 5,
    });
    expect(patchedBody.data.version).toBe(2);

    const unauthorizedDel = await fromApp(
      `/api/v1/storage/sample-room-1/collections/dishes/${collabId}`,
      { method: "DELETE", headers: { Cookie: memberCookie } },
    );
    expect(unauthorizedDel.status).toBe(403);

    const ownerOnlyCreate = await fromApp("/api/v1/storage/sample-room-1/collections/dishes", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: memberCookie },
      body: JSON.stringify({
        data: { name: "成员甲私藏甜品铺", category: "dessert", _acl: "owner_only" },
      }),
    });
    expect(ownerOnlyCreate.status).toBe(201);
    const ownerRecId = (await readJson<OkBox<CollectionRecordDto>>(ownerOnlyCreate)).data.id;

    for (const mode of ["shallow_merge", "replace"] as const) {
      const blocked = await fromApp(
        `/api/v1/storage/sample-room-1/collections/dishes/${ownerRecId}`,
        {
          method: "PATCH",
          headers: { "Content-Type": "application/json", Cookie: adminCookie },
          body: JSON.stringify({ patch: { name: "越权修改" }, mode }),
        },
      );
      expect(blocked.status).toBe(403);
    }

    const ownerReplace = await fromApp(
      `/api/v1/storage/sample-room-1/collections/dishes/${ownerRecId}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: memberCookie },
        body: JSON.stringify({
          patch: { name: "成员甲私藏糖水铺 v2", category: "dessert" },
          mode: "replace",
        }),
      },
    );
    expect(ownerReplace.status).toBe(200);
    expect((await readJson<OkBox<CollectionRecordDto>>(ownerReplace)).data.accessPolicy).toBe(
      "owner_only",
    );

    const stillBlocked = await fromApp(
      `/api/v1/storage/sample-room-1/collections/dishes/${ownerRecId}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: adminCookie },
        body: JSON.stringify({ patch: { name: "再次尝试越权" }, mode: "shallow_merge" }),
      },
    );
    expect(stillBlocked.status).toBe(403);

    const filteredRes = await fromApp(
      `/api/v1/storage/sample-room-1/collections/dishes?filter=${encodeURIComponent(
        JSON.stringify({ category: "hotpot" }),
      )}`,
      { headers: { Cookie: memberCookie } },
    );
    expect(filteredRes.status).toBe(200);
    const filteredData = (await readJson<OkBox<CollectionRecordDto[]>>(filteredRes)).data;
    expect(filteredData.map((d) => d.id)).toEqual([collabId]);

    const fixedSameTimestamp = new Date("2026-12-10T08:00:00.123456Z");
    const batchValues = Array.from({ length: 55 }, (_, idx) => ({
      appSlug: "sample-room-2",
      collection: "ideas",
      data: {
        title: `提案 #${idx + 1}`,
        voterIds: idx === 0 ? ["u1", "u2", "u3", "u4", "u5", "u6"] : ["u1"],
      },
      createdBy: adminUserId,
      updatedBy: adminUserId,
      createdAt:
        idx < 20 ? fixedSameTimestamp : new Date(fixedSameTimestamp.getTime() + idx * 1000),
      updatedAt: fixedSameTimestamp,
    }));
    await dbHandle.db.insert(schema.miniappRecords).values(batchValues);

    const collectedIds: string[] = [];
    const collectedRecords: Array<{ id: string; data: { title: string; voterIds: string[] } }> = [];
    let cursor: string | null = null;
    do {
      const qs = new URLSearchParams({ limit: "15", order: "desc" });
      if (cursor) qs.set("cursor", cursor);
      const pageRes = await fromApp(
        `/api/v1/storage/sample-room-2/collections/ideas?${qs.toString()}`,
        { headers: { Cookie: memberCookie } },
      );
      expect(pageRes.status).toBe(200);
      const pageJson =
        await readJson<OkBox<Array<{ id: string; data: { title: string; voterIds: string[] } }>>>(
          pageRes,
        );
      for (const item of pageJson.data) {
        collectedIds.push(item.id);
        collectedRecords.push(item);
      }
      cursor = pageJson.meta?.hasMore ? (pageJson.meta.nextCursor ?? null) : null;
    } while (cursor);

    expect(collectedIds.length).toBe(55);
    expect(new Set(collectedIds).size).toBe(55);

    const ranked = [...collectedRecords].sort(
      (a, b) => b.data.voterIds.length - a.data.voterIds.length,
    );
    expect(ranked[0]?.data.title).toBe("提案 #1");
  });

  it.skipIf(!process.env.TEST_DATABASE_URL?.startsWith("postgres"))(
    "rechecks the collection policy after a concurrent PostgreSQL owner update commits",
    async () => {
      const created = await fromApp("/api/v1/storage/sample-room-1/collections/dishes", {
        method: "POST",
        headers: { Cookie: adminCookie, "Content-Type": "application/json" },
        body: JSON.stringify({ data: { name: "shared" } }),
      });
      expect(created.status).toBe(201);
      const {
        data: { id },
      } = await readJson<OkBox<CollectionRecordDto>>(created);
      const owner = new pg.Client({ connectionString: process.env.TEST_DATABASE_URL });
      await owner.connect();
      let pending: Promise<Response> | undefined;
      try {
        await owner.query("BEGIN");
        await owner.query(
          "UPDATE miniapp_records SET access_policy = 'owner_only', version = version + 1 WHERE id = $1 AND created_by = $2",
          [id, adminUserId],
        );
        pending = Promise.resolve(
          fromApp(`/api/v1/storage/sample-room-1/collections/dishes/${id}`, {
            method: "PATCH",
            headers: { Cookie: memberCookie, "Content-Type": "application/json" },
            body: JSON.stringify({ patch: { name: "member edit" }, mode: "shallow_merge" }),
          }),
        );
        await expect
          .poll(
            async () => {
              const result = await owner.query(
                "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid))) AS waiting",
              );
              return result.rows[0].waiting;
            },
            { timeout: 5000 },
          )
          .toBe(true);
        await owner.query("COMMIT");
        expect((await pending).status).toBe(403);
        const result = await owner.query(
          "SELECT access_policy, data, version FROM miniapp_records WHERE id = $1",
          [id],
        );
        expect(result.rows[0]).toEqual({
          access_policy: "owner_only",
          data: { name: "shared" },
          version: 2,
        });
      } finally {
        await owner.end(); // Rolls back and releases the lock if an assertion failed.
        await pending;
      }
    },
  );

  const fileRows = (id: string) =>
    dbHandle.db.select().from(schema.files).where(eq(schema.files.id, id));
  const removeFile = (url: string, cookie: string) =>
    fromApp(url, { method: "DELETE", headers: { cookie } });

  async function expectRemoved(file: UploadedFileDto, path: string, cookie: string) {
    const response = await removeFile(file.url, cookie);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true, data: { deleted: true } });
    await expect(readFile(path)).rejects.toMatchObject({ code: "ENOENT" });
    expect(await fileRows(file.id)).toEqual([]);
    expect(
      await dbHandle.db.select().from(schema.users).where(eq(schema.users.avatarFileId, file.id)),
    ).toEqual([]);
    const headers = { cookie };
    expect((await fromApp(file.url, { headers })).status).toBe(404);
    const me = await fromApp("/api/v1/auth/me", { headers });
    expect((await readJson<OkBox<CurrentUserDto>>(me)).data).toMatchObject({
      avatarFileId: null,
      avatarUrl: null,
    });
  }

  async function uploadText() {
    const body = new FormData();
    body.set("file", new Blob(["sample"], { type: "text/plain" }), "sample.txt");
    const response = await fromApp("/api/v1/files/upload", {
      method: "POST",
      headers: { cookie: adminCookie },
      body,
    });
    expect(response.status).toBe(201);
    const file = (await readJson<OkBox<UploadedFileDto>>(response)).data;
    expect(file.mimeType).toBe("text/plain");
    const [row] = await fileRows(file.id);
    if (!row) throw new Error("missing upload");
    const path = join(uploadTmpDir, row.storagePath);
    expect(await readFile(path, "utf8")).toBe("sample");
    return { file, row, path };
  }

  it("5. validates upload magic bytes, converts PNG via sharp to WebP, streams under auth, and falls back avatar on deletion", async () => {
    const xssForm = new FormData();
    xssForm.append(
      "file",
      new File(["<svg onload='alert(1)'></svg>"], "evil.svg", { type: "image/svg+xml" }),
    );
    const xssRes = await fromApp("/api/v1/files/upload", {
      method: "POST",
      headers: { Cookie: memberCookie },
      body: xssForm,
    });
    expect(xssRes.status).toBe(400);

    const pngBuffer = await sharp({
      create: {
        width: 96,
        height: 96,
        channels: 3,
        background: { r: 37, g: 99, b: 235 },
      },
    })
      .png()
      .toBuffer();

    const uploadForm = new FormData();
    uploadForm.append(
      "file",
      new File([new Uint8Array(pngBuffer)], "avatar.png", { type: "image/png" }),
    );
    uploadForm.append("appSlug", "shell");

    const uploadRes = await fromApp("/api/v1/files/upload", {
      method: "POST",
      headers: { Cookie: memberCookie },
      body: uploadForm,
    });
    expect(uploadRes.status).toBe(201);
    const uploaded = (await readJson<OkBox<UploadedFileDto>>(uploadRes)).data;
    expect(uploaded.mimeType).toBe("image/webp");
    expect(uploaded.width).toBe(96);
    expect(uploaded.height).toBe(96);

    const downloadRes = await fromApp(uploaded.url, {
      headers: { Cookie: adminCookie },
    });
    expect(downloadRes.status).toBe(200);
    expect(downloadRes.headers.get("content-type")).toBe("image/webp");
    expect(downloadRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(downloadRes.headers.get("cache-control")).toContain("private");
    const downloadedBytes = Buffer.from(await downloadRes.arrayBuffer());
    expect(downloadedBytes.subarray(8, 12).toString("ascii")).toBe("WEBP");

    const cross = { Cookie: adminCookie, "X-Daydream-Caller-Scope": "probe" };
    expect((await fromApp(uploaded.url, { headers: cross })).status).toBe(403);
    const bindAvatar = (cookie: string, avatarFileId: string | null) =>
      fromApp("/api/v1/members/me", {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ avatarFileId }),
      });
    expect((await bindAvatar(adminCookie, uploaded.id)).status).toBe(403);
    const setAvatarRes = await fromApp("/api/v1/members/me", {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: memberCookie },
      body: JSON.stringify({ avatarFileId: uploaded.id }),
    });
    expect(setAvatarRes.status).toBe(200);
    expect((await readJson<OkBox<CurrentUserDto>>(setAvatarRes)).data.avatarUrl).toBe(
      `/api/v1/files/${uploaded.id}`,
    );

    const publicAvatar = await fromApp(uploaded.url, { headers: cross });
    expect(publicAvatar.status).toBe(200);
    expect(Buffer.from(await publicAvatar.arrayBuffer())).toEqual(downloadedBytes);
    expect((await fromApp(uploaded.url, { method: "DELETE", headers: cross })).status).toBe(403);
    expect((await bindAvatar(memberCookie, null)).status).toBe(200);
    expect((await fromApp(uploaded.url, { headers: cross })).status).toBe(403);
    expect((await bindAvatar(memberCookie, uploaded.id)).status).toBe(200);
    const [row] = await fileRows(uploaded.id);
    if (!row) throw new Error("missing avatar");
    const path = join(uploadTmpDir, row.storagePath);
    expect(await readFile(path)).toEqual(downloadedBytes);
    // A directory cannot be unlinked, even when the test runs with elevated privileges.
    await rename(path, `${path}.saved`);
    await mkdir(path);
    try {
      expect((await removeFile(uploaded.url, memberCookie)).status).toBe(500);
      expect(await fileRows(uploaded.id)).toEqual([row]);
      expect(
        await dbHandle.db
          .select({ avatar: schema.users.avatarFileId })
          .from(schema.users)
          .where(eq(schema.users.id, memberUserId)),
      ).toEqual([{ avatar: uploaded.id }]);
    } finally {
      await rmdir(path);
      await rename(`${path}.saved`, path);
    }
    await expectRemoved(uploaded, path, memberCookie);
  });

  it("preserves text and metadata on forbidden DELETE, then removes both for the owner", async () => {
    const { file, row, path } = await uploadText();
    expect((await removeFile(file.url, memberCookie)).status).toBe(403);
    expect(await readFile(path, "utf8")).toBe("sample");
    expect(await fileRows(file.id)).toEqual([row]);
    await expectRemoved(file, path, adminCookie);
  });

  it("allows metadata cleanup when the file is already missing", async () => {
    const { file, path } = await uploadText();
    await unlink(path);
    await expectRemoved(file, path, adminCookie);
  });

  it("refuses a sibling path sharing the upload directory prefix", async () => {
    const { file, row, path } = await uploadText();
    const sibling = await mkdtemp(`${uploadTmpDir}-outside-`);
    const outside = join(sibling, "keep.txt");
    const setPath = (storagePath: string) =>
      dbHandle.db.update(schema.files).set({ storagePath }).where(eq(schema.files.id, file.id));
    try {
      await writeFile(outside, "keep");
      await setPath(`../${basename(sibling)}/keep.txt`);
      expect((await removeFile(file.url, adminCookie)).status).toBe(403);
      expect(await readFile(outside, "utf8")).toBe("keep");
      expect(await fileRows(file.id)).toHaveLength(1);
    } finally {
      await setPath(row.storagePath);
      await rm(sibling, { recursive: true, force: true });
    }
    await expectRemoved(file, path, adminCookie);
  });

  it("6. rejects Emoji reactions, links root comments across drawer/lobby/feed, cascades soft-delete, and serves gated OpenAPI 3.1", async () => {
    const emojiRes = await fromApp("/api/v1/social/apps/sample-room-1/reactions/toggle", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: memberCookie },
      body: JSON.stringify({ targetKey: "root", reactionType: "fire_emoji_not_allowed" }),
    });
    expect(emojiRes.status).toBe(400);

    const toggleOn = await fromApp("/api/v1/social/apps/sample-room-1/reactions/toggle", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: memberCookie },
      body: JSON.stringify({ targetKey: "root", reactionType: "sparkles" }),
    });
    expect(toggleOn.status).toBe(200);
    expect((await readJson<OkBox<ReactionSummaryDto>>(toggleOn)).data.counts.sparkles).toBe(1);

    const specialContent = '测试特殊字符 <script>&"合成消息"</script>';
    const commentRes = await fromApp("/api/v1/social/apps/sample-room-1/comments", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: memberCookie },
      body: JSON.stringify({ targetKey: "root", content: specialContent }),
    });
    expect(commentRes.status).toBe(201);
    const commentId = (await readJson<OkBox<CommentDto>>(commentRes)).data.id;

    const summary1 = await readJson<OkBox<SocialSummaryDto>>(
      await fromApp("/api/v1/social/apps/sample-room-1/summary?targetKey=root", {
        headers: { Cookie: adminCookie },
      }),
    );
    expect(summary1.data.comments).toHaveLength(1);
    expect(summary1.data.comments[0]?.content).toBe(specialContent);

    const lobby1 = await readJson<OkBox<LobbyMetaDto>>(
      await fromApp("/api/v1/miniapps/lobby-meta", { headers: { Cookie: adminCookie } }),
    );
    expect(lobby1.data.apps["sample-room-1"]?.commentCount).toBe(1);

    const feed1 = await readJson<OkBox<ActivityEventDto[]>>(
      await fromApp("/api/v1/social/feed", { headers: { Cookie: adminCookie } }),
    );
    expect(
      feed1.data.some((e) => e.eventType === "comment_posted" && e.summary === specialContent),
    ).toBe(true);

    const delComment = await fromApp(`/api/v1/social/comments/${commentId}`, {
      method: "DELETE",
      headers: { Cookie: memberCookie },
    });
    expect(delComment.status).toBe(200);

    const summary2 = await readJson<OkBox<SocialSummaryDto>>(
      await fromApp("/api/v1/social/apps/sample-room-1/summary?targetKey=root", {
        headers: { Cookie: adminCookie },
      }),
    );
    expect(summary2.data.comments).toHaveLength(0);

    const lobby2 = await readJson<OkBox<LobbyMetaDto>>(
      await fromApp("/api/v1/miniapps/lobby-meta", { headers: { Cookie: adminCookie } }),
    );
    expect(lobby2.data.apps["sample-room-1"]?.commentCount ?? 0).toBe(0);

    const feed2 = await readJson<OkBox<ActivityEventDto[]>>(
      await fromApp("/api/v1/social/feed", { headers: { Cookie: adminCookie } }),
    );
    expect(feed2.data.some((e) => e.summary === specialContent)).toBe(false);

    const openApiRes = await fromApp("/api/openapi.json", {
      headers: { Cookie: adminCookie },
    });
    expect(openApiRes.status).toBe(200);
    const spec = await readJson<{ openapi: string; paths: Record<string, unknown> }>(openApiRes);
    expect(spec.openapi).toBe("3.1.0");
    expect(spec.paths["/api/v1/storage/{appSlug}/kv/{key}"]).toBeDefined();

    const docsRes = await fromApp("/api/docs", {
      headers: { Cookie: adminCookie },
    });
    expect(docsRes.status).toBe(200);
    expect(await docsRes.text()).toContain("Daydream Hotel API Reference");
  });

  it("enforces isolated development bearer, signed challenges, expiry, replay, suppression and late errors", async () => {
    const origin = "https://suite.invalid";
    const key = "P".repeat(40);
    const development = {
      isProduction: false,
      authChannelPolicy: "bearer_only" as const,
      appOrigin: origin,
      internalProxySecret: key,
      authSecret: "S".repeat(40),
    };
    const withDocs = (value: string | undefined) => {
      vi.stubEnv("ENABLE_API_DOCS", value);
      try {
        return createApp({ db: dbHandle.db, config: loadConfig(development) });
      } finally {
        vi.unstubAllEnvs();
      }
    };
    const service = withDocs("true");
    const call = async (
      path: string,
      body?: unknown,
      token?: string,
      challenge?: string,
      extra: Record<string, string> = {},
    ) => {
      const response = await service.request(`/api/v1/${path}`, {
        method: body ? "POST" : "GET",
        headers: {
          "x-internal-proxy-secret": key,
          Origin: origin,
          "content-type": "application/json",
          ...(token ? { authorization: `Bearer ${token}` } : {}),
          ...(challenge ? { "x-daydream-passkey-challenge": challenge } : {}),
          ...extra,
        },
        body: JSON.stringify(body),
      });
      expect(response.headers.has("set-cookie")).toBe(false);
      if (!response.ok)
        for (const h of ["x-daydream-session-token", "x-daydream-passkey-challenge"])
          expect(response.headers.has(h)).toBe(false);
      return response;
    };
    const session = "x-daydream-session-token";
    const pk = "x-daydream-passkey-challenge";
    const credentials = { username: "admin", password: "InitialAdminPassword123!" };
    const login = await call("auth/login", credentials);
    const token = login.headers.get(session) ?? "";
    expect(token).toBeTruthy();
    const defaults = withDocs(undefined);
    const disabled = withDocs("false");
    for (const path of ["/api/openapi.json", "/api/docs"]) {
      const proxy = { "x-internal-proxy-secret": key, Origin: origin };
      const headers = { ...proxy, authorization: `Bearer ${token}` };
      expect((await defaults.request(path, { headers })).status).toBe(200);
      expect((await disabled.request(path, { headers })).status).toBe(404);
      expect((await service.request(path, { headers: proxy })).status).toBe(401);
      expect((await service.request(path, { headers })).status).toBe(200);
    }
    expect(
      (
        await call("auth/me", undefined, undefined, undefined, {
          cookie: `dh_session=${token}`,
          "x-daydream-auth-mode": "cookie",
        })
      ).status,
    ).toBe(401);
    expect((await call("auth/me", undefined, token)).status).toBe(200);
    const expireSoon = () =>
      dbHandle.db
        .update(schema.sessions)
        .set({ expiresAt: new Date(Date.now() + 86400000) })
        .where(eq(schema.sessions.userId, adminUserId));
    await expireSoon();
    expect((await call("auth/me", undefined, token)).headers.get(session)).toBeTruthy();
    await expireSoon();
    const other = await call(
      "auth/login",
      { username: "member_alpha", password: "AlphaNewPassword456!" },
      token,
    );
    const next = other.headers.get(session) ?? "";
    expect(next).toBeTruthy();
    expect(
      (await readJson<OkBox<CurrentUserDto>>(await call("auth/me", undefined, next))).data.id,
    ).toBe(memberUserId);
    await expireSoon();
    expect((await call("missing", undefined, token)).status).toBe(404);
    await expireSoon();
    expect(
      (
        await call("auth/me", undefined, token, undefined, { Origin: "https://other.invalid" })
      ).headers.has(session),
    ).toBe(false);
    await dbHandle.db
      .update(schema.sessions)
      .set({ expiresAt: new Date(Date.now() + 86400000) })
      .where(eq(schema.sessions.userId, memberUserId));
    expect((await call("invites", {}, next)).status).toBe(403);
    await expireSoon();
    const error = vi.spyOn(dbHandle.db, "insert").mockImplementationOnce(() => {
      throw new Error(`sensitive fixture ${credentials.password} ${token}`);
    });
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const failed = await call("invites", {}, token);
      expect(failed.status).toBe(500);
      const body = await readJson<ErrBox>(failed);
      const requestId = body.error.details?.requestId;
      expect(requestId).toMatch(/^[a-f0-9-]{36}$/);
      expect(body).toEqual({
        ok: false,
        error: {
          code: "INTERNAL_ERROR",
          message: "服务端内部处理异常，请稍后重试",
          details: { requestId },
        },
      });
      expect(logged.mock.calls).toEqual([[`[API_ERROR][requestId=${requestId}]`]]);
    } finally {
      logged.mockRestore();
      error.mockRestore();
    }
    const fixtures = buildSoftwarePasskeyFixtures("suite.invalid", origin);
    await dbHandle.db
      .insert(schema.verifications)
      .values({ identifier: "obsolete", value: "{}", expiresAt: new Date(1) });
    const reg = await call("auth/passkey/generate-register-options", undefined, token);
    expect(
      await dbHandle.db
        .select()
        .from(schema.verifications)
        .where(eq(schema.verifications.identifier, "obsolete")),
    ).toHaveLength(0);
    const challenge = reg.headers.get(pk) ?? "";
    expect(challenge).toBeTruthy();
    const proof = {
      response: fixtures.createRegistrationResponse(
        (await readJson<OkBox<{ challenge: string }>>(reg)).data.challenge,
      ),
    };
    const verify = "auth/passkey/verify-registration";
    expect(
      (
        await call(verify, proof, token, undefined, {
          cookie: `better-auth.better-auth-passkey=${challenge}`,
        })
      ).status,
    ).toBe(400);
    for (const bad of [
      `name=${challenge}`,
      `${challenge};dh_session=a`,
      `${challenge},${challenge}`,
      `${challenge} x`,
      "x".repeat(4097),
      "a.b",
    ]) {
      expect((await call(verify, proof, token, bad)).status).toBeGreaterThanOrEqual(400);
    }
    expect((await call(verify, proof, token, challenge)).status).toBe(201);
    const gen = "auth/passkey/generate-authenticate-options";
    expect((await call(`${gen}?username=${"a".repeat(129)}`)).status).toBe(400);
    expect((await call(gen, { username: "a".repeat(129) })).status).toBe(400);
    for (const expired of [true, false]) {
      const generated = await call(gen, { username: "admin" });
      const body = {
        response: fixtures.createAuthenticationResponse(
          (await readJson<OkBox<{ challenge: string }>>(generated)).data.challenge,
        ),
      };
      if (expired) await dbHandle.db.update(schema.verifications).set({ expiresAt: new Date(1) });
      const authenticate = () =>
        call(
          "auth/passkey/verify-authentication",
          body,
          undefined,
          generated.headers.get(pk) ?? "",
        );
      const result = await authenticate();
      if (expired) expect(result.status).toBeGreaterThanOrEqual(400);
      else {
        expect(result.status).toBe(200);
        expect(result.headers.get(session)).toBeTruthy();
        expect((await authenticate()).status).toBeGreaterThanOrEqual(400);
      }
    }
    await expireSoon();
    const logout = await call("auth/logout", {}, token);
    expect(logout.status).toBe(200);
    expect(logout.headers.has(session)).toBe(false);
    expect((await call("auth/me", undefined, token)).status).toBe(401);
  }, 30000);

  it("rejects weak or reused passwords without changing credentials, sessions or invite counts, permits legacy login", async () => {
    const headers = { Cookie: adminCookie, "Content-Type": "application/json" };
    const invite = await readJson<OkBox<InviteCodeDto>>(
      await fromApp("/api/v1/invites", { headers, method: "POST", body: "{}" }),
    );
    const snapshot = async () =>
      JSON.stringify([
        await dbHandle.db.select().from(schema.accounts),
        await dbHandle.db.select().from(schema.inviteCodes),
        await dbHandle.db.select().from(schema.sessions),
      ]);
    const prior = await snapshot();
    for (const password of ["password", "测试管理员测试管理员测试管理员"]) {
      const response = await fromApp("/api/v1/auth/register-with-invite", {
        method: "POST",
        headers,
        body: JSON.stringify({
          username: "tester",
          displayName: "测试管理员",
          password,
          inviteCode: invite.data.code,
        }),
      });
      expect(response.status).toBe(400);
      expect(await response.text()).not.toContain(password);
    }
    for (const newPassword of ["password", "InitialAdminPassword123!"]) {
      const response = await fromApp("/api/v1/members/me", {
        method: "PATCH",
        headers,
        body: JSON.stringify({ currentPassword: "InitialAdminPassword123!", newPassword }),
      });
      expect(response.status).toBe(400);
      expect(await response.text()).not.toContain(newPassword);
    }
    expect(await snapshot()).toEqual(prior);
    const [member] = await dbHandle.db
      .insert(schema.users)
      .values({
        username: "legacy",
        displayName: "legacy",
        email: "legacy@daydream.internal",
        emailVerified: true,
      })
      .returning();
    if (!member) throw new Error();
    await dbHandle.db.insert(schema.accounts).values({
      accountId: member.id,
      userId: member.id,
      providerId: "credential",
      passwordHash: await hashPasswordArgon2id("password"),
    });
    expect(
      (
        await fromApp("/api/v1/auth/login", {
          method: "POST",
          headers,
          body: JSON.stringify({ username: "legacy", password: "password" }),
        })
      ).status,
    ).toBe(200);
  });

  it("limits raw transport after proxy identity and before body reads, including bare health", async () => {
    const key = "trusted";
    const svc = createApp({ db: dbHandle.db, config: loadConfig({ internalProxySecret: key }) });
    for (const [method, path, limit] of [
      ["POST", "/api/v1/miniapps/x/favorite", 262144],
      ["PUT", "/api/v1/storage/x/kv/k", 327680],
    ] as const) {
      for (const length of [false, true])
        for (const n of [limit, limit + 1])
          for (const secret of ["", "wrong", key]) {
            let reads = 0;
            const stream = new ReadableStream(
              {
                pull(controller) {
                  reads++;
                  controller.enqueue(Buffer.alloc(n));
                  controller.close();
                },
              },
              { highWaterMark: 0 },
            );
            const req = new Request(`http://localhost${path}`, {
              method,
              body: stream,
              duplex: "half",
              headers: {
                Origin: testOrigin,
                ...(length ? { "content-length": String(n) } : {}),
                ...(secret ? { "x-internal-proxy-secret": secret } : {}),
              },
            } as RequestInit);
            const res = await svc.request(req);
            expect(res.status).toBe(secret !== key ? 403 : n > limit ? 413 : 401);
            expect((await readJson<ErrBox>(res)).error.code).toBe(
              secret !== key ? "FORBIDDEN_ROLE" : n > limit ? "PAYLOAD_TOO_LARGE" : "AUTH_REQUIRED",
            );
            if (secret !== key) expect(reads).toBe(0);
          }
    }
    for (const remoteAddress of ["127.0.0.1", "::1", "::ffff:127.0.0.1", "10.0.0.1", undefined]) {
      const env = { incoming: { socket: { remoteAddress } } };
      const health = "/api/v1/health";
      expect((await svc.request(health, {}, env)).status).toBe(
        remoteAddress && remoteAddress !== "10.0.0.1" ? 200 : 403,
      );
      for (const name of [
        "via",
        "x-real-ip",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-internal-proxy-secret",
      ])
        expect((await svc.request(health, { headers: { [name]: "wrong" } }, env)).status).toBe(403);
      expect((await svc.request(`${health}/`, {}, env)).status).toBe(403);
      expect((await svc.request("/api/v1/%68ealth", {}, env)).status).toBe(403);
      expect((await svc.request(health, { method: "HEAD" }, env)).status).toBe(403);
    }
  });

  it("checks both SDK storage budgets and actual authenticated OpenAPI", async () => {
    const spec = await readJson<{
      paths: Record<
        string,
        Record<string, { responses: Record<string, { headers?: Record<string, unknown> }> }>
      >;
    }>(await fromApp("/api/openapi.json", { headers: { cookie: adminCookie } }));
    for (const [path, ops] of Object.entries(spec.paths)) {
      if (path.endsWith("/health")) continue;
      for (const op of Object.values(ops)) {
        expect(op.responses[413], path).toBeDefined();
        expect(op.responses[429]?.headers?.["Retry-After"], path).toBeDefined();
      }
    }
    expect(
      Object.keys(spec.paths["/api/v1/auth/passkey/generate-authenticate-options"] ?? {}).sort(),
    ).toEqual(["get", "post"]);
    configureDaydreamSdk({ apiBaseUrl: "" });
    for (const length of [false, true]) {
      const mock = vi.spyOn(globalThis, "fetch").mockImplementation(async (path, init) => {
        const headers = new Headers(init?.headers);
        headers.set("cookie", adminCookie);
        if (length && init?.body)
          headers.set("content-length", String(Buffer.byteLength(String(init.body))));
        return fromApp(String(path), { ...init, headers });
      });
      try {
        const root = "/api/v1/storage/sample-room-1/";
        const kv = `${root}kv/max${length}`;
        const collection = `${root}collections/max${length}`;
        const obj = (n: number) => ({ x: "z".repeat(n - 8) });
        const write = (method: string, url: string, value: unknown, pad = 0) =>
          apiFetch<{ id: string }>(url, { method, body: JSON.stringify(value).padEnd(pad) });
        const read = () =>
          Promise.all([
            apiFetch<{ value: unknown }>(kv),
            apiFetch<CollectionRecordDto[]>(collection),
          ]);
        const exact = obj(262144);
        await write("PUT", kv, { scope: "user", value: exact }, 327680);
        const record = await write("POST", collection, { data: exact }, 327680);
        const row = `${collection}/${record.id}`;
        expect((await read())[1][0]?.data).toEqual(exact);
        const modified = { y: exact.x };
        await write("PATCH", row, { patch: modified, mode: "replace" }, 327680);
        const snapshot = await read();
        expect(snapshot[0].value).toEqual(exact);
        expect(snapshot[1][0]?.data).toEqual(modified);
        for (const [method, url, key] of [
          ["PUT", kv, "value"],
          ["POST", collection, "data"],
          ["PATCH", row, "patch"],
        ] as const) {
          await expect(
            write(method, url, { [key]: obj(262145), mode: "replace" }),
          ).rejects.toMatchObject({
            status: 413,
            code: "PAYLOAD_TOO_LARGE",
            details: { sizeBytes: 262145 },
          });
          await expect(write(method, url, { [key]: {} }, 327681)).rejects.toMatchObject({
            status: 413,
            details: { layer: "transport" },
          });
        }
        await expect(
          write("PATCH", row, { patch: { x: 1 }, mode: "shallow_merge" }),
        ).rejects.toMatchObject({ status: 413, details: { maxBytes: 262144 } });
        await expect(
          write("POST", "/api/v1/miniapps/sample-room-1/favorite", {}, 262145),
        ).rejects.toMatchObject({ status: 413, details: { layer: "transport" } });
        expect(await read()).toEqual(snapshot);
      } finally {
        mock.mockRestore();
      }
    }
  }, 30000);

  it("admits 1+2 before upload reads, returns 429 on fourth, preserves 413 and unlinks failed inserts", async () => {
    const path = "/api/v1/files/upload";
    const headers = { cookie: adminCookie };
    const reads = [0, 0, 0, 0];
    const controllers: ReadableStreamDefaultController<Uint8Array>[] = [];
    const aborts = reads.map(() => new AbortController());
    const slots = vi.spyOn(UploadAdmissionGate.prototype, "run");
    const start = (i: number) => {
      const stream = new ReadableStream<Uint8Array>(
        {
          start(c) {
            controllers.push(c);
          },
          pull() {
            reads[i] = 1;
          },
        },
        { highWaterMark: 0 },
      );
      return fromApp(
        new Request(`http://localhost${path}`, {
          method: "POST",
          headers,
          body: stream,
          duplex: "half",
          signal: aborts[i]?.signal,
        } as RequestInit),
      );
    };
    const requests = [];
    for (let i = 0; i < 4; i++) {
      requests.push(start(i));
      await vi.waitFor(() => expect(slots).toHaveBeenCalledTimes(i + 1));
    }
    slots.mockRestore();
    const fourth = await requests[3];
    expect(fourth?.status).toBe(429);
    expect(fourth?.headers.get("Retry-After")).toBe("3");
    expect(reads).toEqual([1, 0, 0, 0]);
    aborts[1]?.abort();
    controllers[0]?.close();
    controllers[2]?.close();
    await Promise.all(requests);
    for (const declared of [false, true]) {
      const bytes = Buffer.alloc(5 * 1048576 + 65537);
      const res = await fromApp(path, {
        method: "POST",
        body: bytes,
        headers: { ...headers, ...(declared ? { "content-length": String(bytes.length) } : {}) },
      });
      expect(res.status).toBe(413);
      expect((await readJson<ErrBox>(res)).error.code).toBe("PAYLOAD_TOO_LARGE");
    }
    const form = new FormData();
    form.set("file", new Blob(["sample"], { type: "text/plain" }), "sample.txt");
    const before = await readdir(uploadTmpDir, { recursive: true });
    const broken = vi.spyOn(dbHandle.db, "insert").mockImplementationOnce(() => {
      throw new Error("fixture");
    });
    const result = await fromApp(path, { method: "POST", headers, body: form });
    broken.mockRestore();
    expect(result.status).toBe(500);
    expect(await readdir(uploadTmpDir, { recursive: true })).toEqual(before);
    const ok = await readJson<OkBox<UploadedFileDto>>(
      await fromApp(path, { method: "POST", headers, body: form }),
    );
    const file = await fromApp(ok.data.url, { headers });
    expect(file.headers.get("cache-control")).toBe("private, no-store");
    expect(await file.text()).toBe("sample");
  }, 15000);
});
