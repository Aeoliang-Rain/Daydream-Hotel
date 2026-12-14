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
  CurrentUserDto,
  KvValueDto,
  UploadedFileDto,
} from "@daydream/contracts";
import { eq, sql } from "drizzle-orm";
import pg from "pg";
import sharp from "sharp";
import { vi } from "vitest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { apiFetch, configureDaydreamSdk } from "../../../../packages/sdk/dist/client.js";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { type DatabaseHandle, createDatabase, ensureBootstrapAdmin, first } from "../db/index.js";
import * as schema from "../db/schema/index.js";
import { digest, mac, randomToken } from "../lib/auth.js";
import { UploadAdmissionGate } from "../modules/files/index.js";
import { StorageQuota } from "../modules/quota/index.js";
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

function withTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(Error(message)), ms);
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
  const nextEvent = async (timeoutMs = 3000): Promise<unknown> => {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const separator = buffer.indexOf("\n\n");
      if (separator >= 0) {
        const frame = buffer.slice(0, separator);
        buffer = buffer.slice(separator + 2);
        const dataLine = frame.split("\n").find((line) => line.startsWith("data: "));
        if (dataLine) return JSON.parse(dataLine.slice(6));
        continue;
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw Error("SSE timeout");
      const result = await withTimeout(reader.read(), remaining, "SSE timeout");
      if (result.done) throw Error("SSE closed");
      buffer += decoder.decode(result.value, { stream: true });
    }
  };
  const waitClosed = async (timeoutMs = 3000): Promise<boolean> => {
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
  };
  return {
    nextEvent,
    waitClosed,
    cancel: () => reader.cancel().catch(() => {}),
  };
}
describe("Daydream Hotel API & PostgreSQL 17 Full Integration Suite", () => {
  let uploadTmpDir: string;
  let dbHandle: DatabaseHandle;
  let app: ReturnType<typeof createApp>;
  let adminCookie = "";
  let adminUserId = "";
  let memberCookie = "";
  let memberUserId = "";
  let member2Cookie = "";
  let member2UserId = "";

  const testOrigin = "https://app.example.test";
  const fromApp = (url: string | Request, init?: RequestInit) => {
    const headers = new Headers(
      init?.headers ?? (url instanceof Request ? url.headers : undefined),
    );
    const token = headers.get("cookie")?.split("=")[1];
    if (token)
      headers.set(
        "X-Daydream-CSRF",
        mac("integration-test-high-entropy-secret-32-bytes", `csrf:${token}`),
      );
    if (!headers.has("origin")) headers.set("origin", testOrigin);
    if (url instanceof Request) {
      if (!url.headers.has("origin")) url.headers.set("origin", testOrigin);
      headers.forEach((v, k) => url.headers.set(k, v));
      return app.request(url);
    }
    return app.request(url, { ...init, headers });
  };
  const testRpId = "localhost";

  beforeAll(async () => {
    uploadTmpDir = await mkdtemp(join(tmpdir(), "daydream-uploads-test-"));
    const dbUrl = process.env.TEST_DATABASE_URL!;
    const config = loadConfig({
      appOrigin: testOrigin,
      instanceId: "be62a173-c47a-4cff-a05a-0e95999a63bf",
      gitOrigin: "https://git.example.test",
      authOrigin: "https://auth.example.test",
      oidcIssuerUrl: "https://auth.example.test/auth/v1/",
      internalProxySecret: null,
      databaseUrl: dbUrl,
      authSecret: "integration-test-high-entropy-secret-32-bytes",
      bootstrapAdminUsername: "admin",
      bootstrapAdminSubject: "admin-subject",
      uploadDir: uploadTmpDir,
      maxUploadSizeMb: 5,
      isProduction: false,
    });

    dbHandle = createDatabase(config.databaseUrl);
    await dbHandle.migrate();
    await ensureBootstrapAdmin(dbHandle.db, config);
    const db = dbHandle.db;
    const [admin] = await db.select().from(schema.users).where(eq(schema.users.role, "admin"));
    const [member] = await db
      .insert(schema.users)
      .values({
        instanceId: config.instanceId,
        oidcSubject: "member-subject",
        oidcIssuer: config.oidcIssuerUrl,
        username: "member_alpha",
        displayName: "成员甲",
        email: "member@example.test",
      })
      .returning();
    async function fixture(userId: string) {
      const token = randomToken();
      await db.insert(schema.sessions).values({
        userId,
        tokenDigest: digest(token),
        sessionEpoch: 0n,
        channel: "web_cookie",
        expiresAt: new Date(Date.now() + 86400000),
        absoluteExpiresAt: new Date(Date.now() + 86400000),
      });
      return `__Host-dh_session=${token}`;
    }
    const [member2] = await db
      .insert(schema.users)
      .values({
        instanceId: config.instanceId,
        oidcSubject: "member-beta-subject",
        oidcIssuer: config.oidcIssuerUrl,
        username: "member_beta",
        displayName: "成员乙",
        email: "member2@example.test",
      })
      .returning();
    adminUserId = admin!.id;
    memberUserId = member!.id;
    member2UserId = member2!.id;
    adminCookie = await fixture(adminUserId);
    memberCookie = await fixture(memberUserId);
    member2Cookie = await fixture(member2UserId);
    app = createApp({ db: dbHandle.db, config });
  });

  afterAll(async () => {
    await dbHandle?.close();
    if (uploadTmpDir) {
      await rm(uploadTmpDir, { recursive: true, force: true });
    }
  });

  it("rejects removed credential routes and mixed browser proofs before parsing", async () => {
    for (const path of ["login", "register-with-invite", "passkey/verify-authentication"]) {
      expect(
        (
          await fromApp(`/api/v1/auth/${path}`, {
            method: "POST",
            headers: { Cookie: adminCookie },
          })
        ).status,
      ).toBe(404);
    }
    for (const header of [
      "cookie",
      "origin",
      "referer",
      "sec-fetch-site",
      "sec-fetch-random",
      "",
    ]) {
      const res = await app.request("/api/v1/auth/native/session", {
        method: "POST",
        headers: header ? { [header]: "", "X-Daydream-Client": "native-rust/2" } : {},
        body: "{",
      });
      expect(res.status).toBe(403);
      expect((await readJson<ErrBox>(res)).error.code).toBe("FORBIDDEN_BROWSER_CONTEXT");
    }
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
      expect(await result.json()).toMatchObject({ ok: false, error: { code: "SANDBOX_RESET" } });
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
    expect(comment.status).toBe(410);
    expect((await request(`${prefix}/summary`, "GET", scope(b.partitionKey))).status).toBe(410);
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
    const staleWrite = await write(headers);
    expect(staleWrite.status).toBe(409);
    expect((await readJson<ErrBox>(staleWrite)).error.code).toBe("SANDBOX_RESET");
    const staleUpload = await upload();
    expect(staleUpload.status).toBe(409);
    expect((await readJson<ErrBox>(staleUpload)).error.code).toBe("SANDBOX_RESET");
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
    const staleClear = await clear(1, crypto.randomUUID());
    expect(staleClear.status).toBe(409);
    expect((await readJson<ErrBox>(staleClear)).error.code).toBe("SANDBOX_RESET");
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
        const lateResponses = await Promise.all(late);
        expect(lateResponses.map((r) => r.status)).toEqual([409, 409, 409]);
        for (const response of lateResponses)
          expect((await readJson<ErrBox>(response)).error.code).toBe("SANDBOX_RESET");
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
        const expiredClear = await clear();
        expect(expiredClear.status).toBe(409);
        expect((await readJson<ErrBox>(expiredClear)).error.code).toBe("SANDBOX_RESET");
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
  it("3. enforces KV scopes, admin-only app writes, CAS/ifAbsent, pagination and safe keys", async () => {
    const route = "/api/v1/storage/sample-room-1/kv";
    const missingRes = await fromApp(`${route}/announcement?scope=app`, {
      headers: { Cookie: adminCookie },
    });
    expect(missingRes.status).toBe(200);
    expect(await readJson<OkBox<KvValueDto>>(missingRes)).toEqual({
      ok: true,
      data: { value: null, version: 0 },
    });

    const memberAppWrite = await fromApp(`${route}/announcement`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: memberCookie },
      body: JSON.stringify({
        scope: "app",
        value: { banner: "改到八点半出发" },
        expectedVersion: 0,
      }),
    });
    expect(memberAppWrite.status).toBe(403);
    expect((await readJson<ErrBox>(memberAppWrite)).error.code).toBe("FORBIDDEN_ROLE");

    const appCreate = await fromApp(`${route}/announcement`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: adminCookie },
      body: JSON.stringify({
        scope: "app",
        value: { banner: "已更新公告" },
        ifAbsent: true,
      }),
    });
    expect(appCreate.status).toBe(200);
    expect((await readJson<OkBox<KvValueDto>>(appCreate)).data.version).toBe(1);
    const appDuplicate = await fromApp(`${route}/announcement`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: adminCookie },
      body: JSON.stringify({
        scope: "app",
        value: { banner: "重复创建" },
        expectedVersion: 0,
      }),
    });
    expect(appDuplicate.status).toBe(409);
    expect(await readJson<ErrBox>(appDuplicate)).toMatchObject({
      ok: false,
      error: {
        code: "CONFLICT_VERSION",
        details: { currentVersion: 1, expectedVersion: 0 },
      },
    });

    const casOk = await fromApp(`${route}/announcement`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: adminCookie },
      body: JSON.stringify({
        scope: "app",
        value: { banner: "最终定在潮汕牛肉火锅" },
        expectedVersion: 1,
      }),
    });
    expect(casOk.status).toBe(200);
    expect((await readJson<OkBox<KvValueDto>>(casOk)).data.version).toBe(2);
    const casStale = await fromApp(`${route}/announcement`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: adminCookie },
      body: JSON.stringify({
        scope: "app",
        value: { banner: "旧版本覆盖尝试" },
        expectedVersion: 1,
      }),
    });
    expect(casStale.status).toBe(409);
    expect((await readJson<ErrBox>(casStale)).error).toMatchObject({
      code: "CONFLICT_VERSION",
      details: { currentVersion: 2, expectedVersion: 1 },
    });
    const invalidIfAbsent = await fromApp(`${route}/announcement`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: adminCookie },
      body: JSON.stringify({
        scope: "app",
        value: { banner: "非法组合" },
        ifAbsent: true,
        expectedVersion: 2,
      }),
    });
    expect(invalidIfAbsent.status).toBe(400);
    expect((await readJson<ErrBox>(invalidIfAbsent)).error.code).toBe("VALIDATION_FAILED");

    const memberAppRead = await fromApp(`${route}/announcement?scope=app`, {
      headers: { Cookie: memberCookie },
    });
    expect(await readJson<OkBox<KvValueDto>>(memberAppRead)).toMatchObject({
      ok: true,
      data: { value: { banner: "最终定在潮汕牛肉火锅" }, version: 2 },
    });
    const memberAppDelete = await fromApp(`${route}/announcement?scope=app`, {
      method: "DELETE",
      headers: { Cookie: memberCookie },
    });
    expect(memberAppDelete.status).toBe(403);
    expect((await readJson<ErrBox>(memberAppDelete)).error.code).toBe("FORBIDDEN_ROLE");
    const adminDelete = await fromApp(`${route}/announcement?scope=app`, {
      method: "DELETE",
      headers: { Cookie: adminCookie },
    });
    expect(adminDelete.status).toBe(200);
    expect(await readJson<OkBox<{ deleted: boolean }>>(adminDelete)).toEqual({
      ok: true,
      data: { deleted: true },
    });
    const adminDeleteAgain = await fromApp(`${route}/announcement?scope=app`, {
      method: "DELETE",
      headers: { Cookie: adminCookie },
    });
    expect(await readJson<OkBox<{ deleted: boolean }>>(adminDeleteAgain)).toEqual({
      ok: true,
      data: { deleted: false },
    });

    for (const [cookie, value] of [
      [memberCookie, { spicy: "hot" }],
      [adminCookie, { spicy: "none" }],
    ] as const) {
      const res = await fromApp(`${route}/diet-pref`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ scope: "user", value, expectedVersion: 0 }),
      });
      expect(res.status).toBe(200);
      expect((await readJson<OkBox<KvValueDto>>(res)).data.version).toBe(1);
    }
    expect(
      (
        await readJson<OkBox<KvValueDto>>(
          await fromApp(`${route}/diet-pref?scope=user`, { headers: { Cookie: memberCookie } }),
        )
      ).data.value,
    ).toEqual({ spicy: "hot" });
    expect(
      (
        await readJson<OkBox<KvValueDto>>(
          await fromApp(`${route}/diet-pref?scope=user`, { headers: { Cookie: adminCookie } }),
        )
      ).data.value,
    ).toEqual({ spicy: "none" });

    const sharedCreate = await fromApp(`${route}/shared:banner`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: memberCookie },
      body: JSON.stringify({ scope: "shared", value: { text: "hi" }, expectedVersion: 0 }),
    });
    expect(sharedCreate.status).toBe(200);
    const sharedAdminRead = await fromApp(`${route}/shared:banner?scope=shared`, {
      headers: { Cookie: adminCookie },
    });
    expect((await readJson<OkBox<KvValueDto>>(sharedAdminRead)).data).toMatchObject({
      value: { text: "hi" },
      version: 1,
    });
    const sharedAdminWrite = await fromApp(`${route}/shared:banner`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: adminCookie },
      body: JSON.stringify({ scope: "shared", value: { text: "bye" }, expectedVersion: 1 }),
    });
    expect(sharedAdminWrite.status).toBe(200);
    expect((await readJson<OkBox<KvValueDto>>(sharedAdminWrite)).data.version).toBe(2);
    const sharedMemberRead = await fromApp(`${route}/shared:banner?scope=shared`, {
      headers: { Cookie: memberCookie },
    });
    expect((await readJson<OkBox<KvValueDto>>(sharedMemberRead)).data).toMatchObject({
      value: { text: "bye" },
      version: 2,
    });
    const sharedDelete = await fromApp(`${route}/shared:banner?scope=shared`, {
      method: "DELETE",
      headers: { Cookie: memberCookie },
    });
    expect(await readJson<OkBox<{ deleted: boolean }>>(sharedDelete)).toEqual({
      ok: true,
      data: { deleted: true },
    });

    for (const index of [1, 2, 3]) {
      const res = await fromApp(`${route}/page:${index}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Cookie: memberCookie },
        body: JSON.stringify({ scope: "shared", value: index, expectedVersion: 0 }),
      });
      expect(res.status).toBe(200);
    }
    const prefix = encodeURIComponent("page:");
    const page1 = await fromApp(`${route}?scope=shared&prefix=${prefix}&limit=2`, {
      headers: { Cookie: memberCookie },
    });
    expect(page1.status).toBe(200);
    expect(await readJson<OkBox<KvValueDto[]>>(page1)).toMatchObject({
      ok: true,
      data: [
        { key: "page:1", version: 1 },
        { key: "page:2", version: 1 },
      ],
      meta: { hasMore: true, nextCursor: "page:2" },
    });
    const page2 = await fromApp(
      `${route}?scope=shared&prefix=${prefix}&limit=2&cursor=${encodeURIComponent("page:2")}`,
      { headers: { Cookie: memberCookie } },
    );
    expect(page2.status).toBe(200);
    const page2Json = await readJson<OkBox<KvValueDto[]>>(page2);
    expect(page2Json.data).toMatchObject([{ key: "page:3", version: 1 }]);
    expect(page2Json.meta).toEqual({ hasMore: false, nextCursor: null });

    for (const cursor of [".", ".."]) {
      const rejected = await fromApp(`${route}?scope=user&cursor=${encodeURIComponent(cursor)}`, {
        headers: { Cookie: memberCookie },
      });
      expect(rejected.status).toBe(400);
      expect((await readJson<ErrBox>(rejected)).error.code).toBe("VALIDATION_FAILED");
    }
    const badKey = await fromApp(`${route}/${encodeURIComponent("bad$key")}`, {
      headers: { Cookie: memberCookie },
    });
    expect(badKey.status).toBe(400);
    expect((await readJson<ErrBox>(badKey)).error.code).toBe("VALIDATION_FAILED");
    const oversized = await fromApp(`${route}/huge`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Cookie: memberCookie },
      body: JSON.stringify({ scope: "user", value: "x".repeat(262145) }),
    });
    expect(oversized.status).toBe(413);
    expect((await readJson<ErrBox>(oversized)).error.code).toBe("PAYLOAD_TOO_LARGE");
  }, 20000);

  it("4. enforces private/members_read/members_write ACL across reads, writes, batches, lists, counts and changes", async () => {
    const coll = "/api/v1/storage/acl-v2/collections/dishes";
    const jsonHeaders = (cookie: string) => ({
      Cookie: cookie,
      "Content-Type": "application/json",
    });
    const create = (cookie: string, body: unknown) =>
      fromApp(coll, { method: "POST", headers: jsonHeaders(cookie), body: JSON.stringify(body) });
    const patch = (cookie: string, id: string, body: unknown) =>
      fromApp(`${coll}/${id}`, {
        method: "PATCH",
        headers: jsonHeaders(cookie),
        body: JSON.stringify(body),
      });
    const remove = (cookie: string, id: string) =>
      fromApp(`${coll}/${id}`, { method: "DELETE", headers: { Cookie: cookie } });
    const get = (cookie: string, id: string) =>
      fromApp(`${coll}/${id}`, { headers: { Cookie: cookie } });
    const list = (cookie: string, query = "") =>
      fromApp(`${coll}${query}`, { headers: { Cookie: cookie } });

    const collabCreate = await create(adminCookie, {
      data: { name: "潮汕牛肉火锅", category: "hotpot", weight: 2 },
    });
    expect(collabCreate.status).toBe(201);
    const collab = (await readJson<OkBox<CollectionRecordDto>>(collabCreate)).data;
    expect(collab.accessPolicy).toBe("members_read");
    expect(collab.createdBy.id).toBe(adminUserId);
    const collabId = collab.id;
    expect((await get(member2Cookie, collabId)).status).toBe(200);
    const blockedReadPatch = await patch(member2Cookie, collabId, {
      patch: { weight: 5 },
      mode: "shallow_merge",
      expectedVersion: 1,
    });
    expect(blockedReadPatch.status).toBe(403);
    expect((await readJson<ErrBox>(blockedReadPatch)).error.code).toBe("FORBIDDEN_ROLE");
    expect((await remove(member2Cookie, collabId)).status).toBe(403);
    expect((await patch(member2Cookie, collabId, { access: "members_write" })).status).toBe(403);
    const collabPatch = await patch(adminCookie, collabId, {
      patch: { weight: 5 },
      mode: "shallow_merge",
      expectedVersion: 1,
    });
    expect(collabPatch.status).toBe(200);
    const patchedBody = await readJson<OkBox<CollectionRecordDto>>(collabPatch);
    expect(patchedBody.data.data).toEqual({
      name: "潮汕牛肉火锅",
      category: "hotpot",
      weight: 5,
    });
    expect(patchedBody.data.version).toBe(2);
    expect(patchedBody.data.accessPolicy).toBe("members_read");
    const collabReplace = await patch(adminCookie, collabId, {
      patch: { name: "潮汕牛肉火锅 v2", category: "hotpot" },
      mode: "replace",
      access: "members_write",
    });
    expect(collabReplace.status).toBe(200);
    expect((await readJson<OkBox<CollectionRecordDto>>(collabReplace)).data).toMatchObject({
      accessPolicy: "members_write",
      version: 3,
      data: { name: "潮汕牛肉火锅 v2", category: "hotpot" },
    });

    const member2Patch = await patch(member2Cookie, collabId, {
      patch: { weight: 7 },
      mode: "shallow_merge",
      expectedVersion: 3,
    });
    expect(member2Patch.status).toBe(200);
    const member2Patched = (await readJson<OkBox<CollectionRecordDto>>(member2Patch)).data;
    expect(member2Patched).toMatchObject({
      version: 4,
      accessPolicy: "members_write",
      data: { name: "潮汕牛肉火锅 v2", category: "hotpot", weight: 7 },
    });
    expect(member2Patched.updatedBy?.id).toBe(member2UserId);
    expect(
      (await patch(member2Cookie, collabId, { patch: { weight: 8 }, access: "members_read" }))
        .status,
    ).toBe(403);
    expect((await remove(member2Cookie, collabId)).status).toBe(403);
    const adminReplaceWrite = await patch(adminCookie, collabId, {
      patch: { name: "成员可写", category: "hotpot", weight: 9 },
      mode: "replace",
    });
    expect(adminReplaceWrite.status).toBe(200);
    expect((await readJson<OkBox<CollectionRecordDto>>(adminReplaceWrite)).data).toMatchObject({
      version: 5,
      accessPolicy: "members_write",
    });
    const memberWriteAgain = await patch(member2Cookie, collabId, {
      patch: { weight: 10 },
      mode: "shallow_merge",
    });
    expect(memberWriteAgain.status).toBe(200);
    expect((await readJson<OkBox<CollectionRecordDto>>(memberWriteAgain)).data).toMatchObject({
      version: 6,
      accessPolicy: "members_write",
      data: { name: "成员可写", category: "hotpot", weight: 10 },
    });

    const privateCreate = await create(memberCookie, {
      data: { name: "成员甲私藏甜品铺", category: "dessert" },
      access: "private",
    });
    expect(privateCreate.status).toBe(201);
    const privateRecord = (await readJson<OkBox<CollectionRecordDto>>(privateCreate)).data;
    expect(privateRecord.accessPolicy).toBe("private");
    expect(privateRecord.createdBy.id).toBe(memberUserId);
    const privateId = privateRecord.id;
    const privateGetBlocked = await get(member2Cookie, privateId);
    expect(privateGetBlocked.status).toBe(404);
    expect((await readJson<ErrBox>(privateGetBlocked)).error.code).toBe("RESOURCE_NOT_FOUND");
    const privatePatchBlocked = await patch(member2Cookie, privateId, {
      patch: { name: "越权修改" },
    });
    expect(privatePatchBlocked.status).toBe(404);
    expect((await readJson<ErrBox>(privatePatchBlocked)).error.code).toBe("RESOURCE_NOT_FOUND");
    expect((await remove(member2Cookie, privateId)).status).toBe(404);
    const privateBatchUpdate = await fromApp(`${coll}/batch`, {
      method: "POST",
      headers: jsonHeaders(member2Cookie),
      body: JSON.stringify({
        operations: [{ op: "update", id: privateId, patch: { name: "批量越权" } }],
      }),
    });
    expect(privateBatchUpdate.status).toBe(404);
    expect((await readJson<ErrBox>(privateBatchUpdate)).error.code).toBe("RESOURCE_NOT_FOUND");
    const privateBatchDelete = await fromApp(`${coll}/batch`, {
      method: "POST",
      headers: jsonHeaders(member2Cookie),
      body: JSON.stringify({ operations: [{ op: "delete", id: privateId }] }),
    });
    expect(privateBatchDelete.status).toBe(404);
    expect((await readJson<ErrBox>(privateBatchDelete)).error.code).toBe("RESOURCE_NOT_FOUND");
    const privateBatchRollback = await fromApp(`${coll}/batch`, {
      method: "POST",
      headers: jsonHeaders(member2Cookie),
      body: JSON.stringify({
        operations: [
          { op: "create", data: { name: "成员乙的回滚尝试" } },
          { op: "update", id: privateId, patch: { name: "越权修改" } },
        ],
      }),
    });
    expect(privateBatchRollback.status).toBe(404);
    expect((await readJson<ErrBox>(privateBatchRollback)).error.code).toBe("RESOURCE_NOT_FOUND");

    const member2List = (
      await readJson<OkBox<CollectionRecordDto[]>>(await list(member2Cookie, "?limit=50"))
    ).data;
    expect(member2List.map((record) => record.id)).toContain(collabId);
    expect(member2List.map((record) => record.id)).not.toContain(privateId);
    expect(member2List.some((record) => record.data.name === "成员乙的回滚尝试")).toBe(false);
    const memberList = (
      await readJson<OkBox<CollectionRecordDto[]>>(await list(memberCookie, "?limit=50"))
    ).data;
    expect(memberList.map((record) => record.id)).toContain(privateId);
    const adminList = (
      await readJson<OkBox<CollectionRecordDto[]>>(await list(adminCookie, "?limit=50"))
    ).data;
    expect(adminList.map((record) => record.id)).toContain(privateId);
    const member2Count = await readJson<OkBox<{ count: number }>>(
      await fromApp(`${coll}/count`, { headers: { Cookie: member2Cookie } }),
    );
    expect(member2Count.data.count).toBe(1);
    const adminCount = await readJson<OkBox<{ count: number }>>(
      await fromApp(`${coll}/count`, { headers: { Cookie: adminCookie } }),
    );
    expect(adminCount.data.count).toBe(2);
    const since = encodeURIComponent(new Date(Date.now() - 60000).toISOString());
    const member2Changes = await readJson<OkBox<Array<{ recordId: string }>>>(
      await fromApp(`${coll}/changes?since=${since}`, { headers: { Cookie: member2Cookie } }),
    );
    expect(member2Changes.data.map((change) => change.recordId)).toEqual([collabId]);
    const adminChanges = await readJson<OkBox<Array<{ recordId: string }>>>(
      await fromApp(`${coll}/changes?since=${since}`, { headers: { Cookie: adminCookie } }),
    );
    expect(adminChanges.data.map((change) => change.recordId)).toEqual(
      expect.arrayContaining([collabId, privateId]),
    );
    const filteredRes = await list(
      member2Cookie,
      `?filter=${encodeURIComponent(JSON.stringify({ category: "hotpot" }))}`,
    );
    expect(filteredRes.status).toBe(200);
    const filteredData = (await readJson<OkBox<CollectionRecordDto[]>>(filteredRes)).data;
    expect(filteredData.map((record) => record.id)).toEqual([collabId]);
    const hiddenFilterRes = await list(
      member2Cookie,
      `?filter=${encodeURIComponent(JSON.stringify({ category: "dessert" }))}`,
    );
    expect((await readJson<OkBox<CollectionRecordDto[]>>(hiddenFilterRes)).data).toEqual([]);

    expect((await get(memberCookie, privateId)).status).toBe(200);
    const ownerReplace = await patch(memberCookie, privateId, {
      patch: { name: "成员甲私藏糖水铺 v2", category: "dessert" },
      mode: "replace",
    });
    expect(ownerReplace.status).toBe(200);
    expect((await readJson<OkBox<CollectionRecordDto>>(ownerReplace)).data).toMatchObject({
      accessPolicy: "private",
      version: 2,
      data: { name: "成员甲私藏糖水铺 v2", category: "dessert" },
    });
    const adminPrivatePatch = await patch(adminCookie, privateId, {
      patch: { weight: 3 },
      mode: "shallow_merge",
    });
    expect(adminPrivatePatch.status).toBe(200);
    expect((await readJson<OkBox<CollectionRecordDto>>(adminPrivatePatch)).data).toMatchObject({
      accessPolicy: "private",
      data: { name: "成员甲私藏糖水铺 v2", category: "dessert", weight: 3 },
    });
    expect((await get(adminCookie, privateId)).status).toBe(200);
    const reveal = await patch(memberCookie, privateId, { access: "members_read" });
    expect(reveal.status).toBe(200);
    expect((await readJson<OkBox<CollectionRecordDto>>(reveal)).data.accessPolicy).toBe(
      "members_read",
    );
    expect((await get(member2Cookie, privateId)).status).toBe(200);
    expect((await patch(member2Cookie, privateId, { patch: { weight: 4 } })).status).toBe(403);
    const secondPrivate = await create(memberCookie, {
      data: { name: "待管理员删除的私藏" },
      access: "private",
    });
    expect(secondPrivate.status).toBe(201);
    const secondPrivateId = (await readJson<OkBox<CollectionRecordDto>>(secondPrivate)).data.id;
    expect((await remove(adminCookie, secondPrivateId)).status).toBe(200);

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
        body: JSON.stringify({ data: { name: "shared" }, access: "members_write" }),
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
          "UPDATE miniapp_records SET access_policy = 'private', version = version + 1 WHERE id = $1 AND created_by = $2",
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
        const blocked = await pending;
        expect(blocked.status).toBe(404);
        expect((await readJson<ErrBox>(blocked)).error.code).toBe("RESOURCE_NOT_FOUND");
        const result = await owner.query(
          "SELECT access_policy, data, version FROM miniapp_records WHERE id = $1",
          [id],
        );
        expect(result.rows[0]).toEqual({
          access_policy: "private",
          data: { name: "shared" },
          version: 2,
        });
      } finally {
        await owner.end(); // Rolls back and releases the lock if an assertion failed.
        await pending;
      }
    },
  );

  it("enforces filter AST mixed-type numeric safety and rejects invalid filters", async () => {
    const coll = "/api/v1/storage/filter-v2/collections/records";
    const create = (data: Record<string, unknown>) =>
      fromApp(coll, {
        method: "POST",
        headers: { Cookie: adminCookie, "Content-Type": "application/json" },
        body: JSON.stringify({ data }),
      });
    const rows: Array<Record<string, unknown>> = [
      { label: "num5", score: 5, tags: ["a", "b"], meta: { stats: { score: 10 } } },
      { label: "num15", score: 15, tags: ["b"], meta: { stats: { score: 20 } } },
      { label: "str7", score: "7", tags: ["a"], meta: { stats: { score: 30 } } },
      { label: "null", score: null },
      { label: "bool", score: true },
      { label: "object", score: { nested: 1 } },
      { label: "array", score: [1, 2] },
      { label: "missing" },
    ];
    for (const data of rows) {
      const response = await create(data);
      expect(response.status).toBe(201);
    }
    const listLabels = async (filter: unknown): Promise<string[]> => {
      const response = await fromApp(
        `${coll}?limit=100&filter=${encodeURIComponent(JSON.stringify(filter))}`,
        { headers: { Cookie: memberCookie } },
      );
      expect(response.status).toBe(200);
      const json = await readJson<OkBox<Array<{ data: { label: string } }>>>(response);
      return json.data.map((record) => record.data.label).sort();
    };
    expect(await listLabels({ score: { $gt: 4 } })).toEqual(["num15", "num5"]);
    expect(await listLabels({ score: { $gte: 5, $lt: 20 } })).toEqual(["num15", "num5"]);
    expect(await listLabels({ score: { $lte: 5 } })).toEqual(["num5"]);
    expect(await listLabels({ score: { $gt: "6" } })).toEqual(["str7"]);
    expect(await listLabels({ score: { $eq: null } })).toEqual(["null"]);
    expect(await listLabels({ score: { $in: [5, "7", null] } })).toEqual(["null", "num5", "str7"]);
    expect(await listLabels({ score: { $exists: false } })).toEqual(["missing"]);
    expect(await listLabels({ "meta.stats.score": { $gte: 10 } })).toEqual([
      "num15",
      "num5",
      "str7",
    ]);
    expect(await listLabels({ meta: { stats: { score: 20 } } })).toEqual(["num15"]);
    const filteredCount = await fromApp(
      `${coll}/count?filter=${encodeURIComponent(JSON.stringify({ score: { $gt: 4 } }))}`,
      { headers: { Cookie: memberCookie } },
    );
    expect(filteredCount.status).toBe(200);
    expect((await readJson<OkBox<{ count: number }>>(filteredCount)).data.count).toBe(2);
    for (const badFilter of [
      "{",
      "[]",
      JSON.stringify({ "a.b.c.d": 1 }),
      JSON.stringify({ "bad/key": 1 }),
      JSON.stringify({ score: { $gt: 5, eq: 1 } }),
      JSON.stringify({ score: { $regex: "x" } }),
      JSON.stringify({ score: { $in: "x" } }),
      JSON.stringify({ score: { $in: Array.from({ length: 51 }, (_, index) => index) } }),
      JSON.stringify(
        Object.fromEntries(Array.from({ length: 17 }, (_, index) => [`field${index}`, 1])),
      ),
      JSON.stringify({ score: { $exists: "yes" } }),
      JSON.stringify({ score: { $gt: null } }),
      `{"score":"${"x".repeat(9000)}"}`,
    ]) {
      const response = await fromApp(`${coll}?limit=10&filter=${encodeURIComponent(badFilter)}`, {
        headers: { Cookie: memberCookie },
      });
      expect(response.status).toBe(400);
      expect((await readJson<ErrBox>(response)).error.code).toBe("VALIDATION_FAILED");
    }
  }, 20000);

  it("supports data.* orderBy with NULLS LAST v2 cursor pagination and rejects cursor mismatches", async () => {
    const coll = "/api/v1/storage/order-v2/collections/ranked";
    const records: CollectionRecordDto[] = [];
    for (const data of [
      { label: "low", rank: 1, tag: "b" },
      { label: "missing" },
      { label: "high", rank: 3, tag: "a" },
      { label: "string", rank: "2", tag: "z" },
      { label: "null", rank: null },
      { label: "mid", rank: 2, tag: "c" },
      { label: "mid2", rank: 2, tag: "d" },
    ]) {
      const response = await fromApp(coll, {
        method: "POST",
        headers: { Cookie: adminCookie, "Content-Type": "application/json" },
        body: JSON.stringify({ data }),
      });
      expect(response.status).toBe(201);
      records.push((await readJson<OkBox<CollectionRecordDto>>(response)).data);
    }
    const byLabel = new Map(records.map((record) => [String(record.data.label), record]));
    const collect = async (params: Record<string, string>) => {
      const seen: CollectionRecordDto[] = [];
      let cursor: string | null = null;
      let pages = 0;
      for (;;) {
        const query = new URLSearchParams({ limit: "2", ...params });
        if (cursor) query.set("cursor", cursor);
        const response = await fromApp(`${coll}?${query.toString()}`, {
          headers: { Cookie: memberCookie },
        });
        expect(response.status).toBe(200);
        const json = await readJson<OkBox<CollectionRecordDto[]>>(response);
        seen.push(...json.data);
        pages++;
        expect(pages).toBeLessThan(10);
        if (!json.meta?.hasMore) {
          expect(json.meta?.nextCursor).toBeNull();
          break;
        }
        expect(typeof json.meta.nextCursor).toBe("string");
        cursor = json.meta.nextCursor;
      }
      expect(new Set(seen.map((record) => record.id)).size).toBe(seen.length);
      expect(seen).toHaveLength(7);
      return seen;
    };
    const tieAscIds = [byLabel.get("mid")!.id, byLabel.get("mid2")!.id].sort();
    const tieAscLabels = tieAscIds.map((id) =>
      String(byLabel.get("mid")!.id === id ? "mid" : "mid2"),
    );
    const tieDescLabels = [...tieAscLabels].reverse();
    const ascRank = await collect({ orderBy: "data.rank", sortType: "number", order: "asc" });
    expect(ascRank.slice(0, 4).map((record) => record.data.label)).toEqual([
      "low",
      ...tieAscLabels,
      "high",
    ]);
    expect(
      ascRank
        .slice(4)
        .map((record) => record.data.label)
        .sort(),
    ).toEqual(["missing", "null", "string"]);
    expect(ascRank.slice(4).map((record) => record.id)).toEqual(
      ascRank
        .slice(4)
        .map((record) => record.id)
        .sort(),
    );
    const descRank = await collect({ orderBy: "data.rank", sortType: "number", order: "desc" });
    expect(descRank.slice(0, 4).map((record) => record.data.label)).toEqual([
      "high",
      ...tieDescLabels,
      "low",
    ]);
    expect(
      descRank
        .slice(4)
        .map((record) => record.data.label)
        .sort(),
    ).toEqual(["missing", "null", "string"]);
    expect(descRank.slice(4).map((record) => record.id)).toEqual(
      descRank
        .slice(4)
        .map((record) => record.id)
        .sort()
        .reverse(),
    );
    const ascTag = await collect({ orderBy: "data.tag", sortType: "string", order: "asc" });
    expect(ascTag.slice(0, 5).map((record) => record.data.label)).toEqual([
      "high",
      "low",
      "mid",
      "mid2",
      "string",
    ]);
    expect(
      ascTag
        .slice(5)
        .map((record) => record.data.label)
        .sort(),
    ).toEqual(["missing", "null"]);
    const descTag = await collect({ orderBy: "data.tag", sortType: "string", order: "desc" });
    expect(descTag.slice(0, 5).map((record) => record.data.label)).toEqual([
      "string",
      "mid2",
      "mid",
      "low",
      "high",
    ]);
    expect(
      descTag
        .slice(5)
        .map((record) => record.data.label)
        .sort(),
    ).toEqual(["missing", "null"]);
    const firstPage = await fromApp(`${coll}?limit=2&orderBy=data.rank&sortType=number&order=asc`, {
      headers: { Cookie: memberCookie },
    });
    const firstJson = await readJson<OkBox<CollectionRecordDto[]>>(firstPage);
    expect(firstJson.meta?.hasMore).toBe(true);
    const cursor = firstJson.meta!.nextCursor!;
    for (const query of [
      `limit=2&orderBy=data.rank&sortType=string&order=asc&cursor=${encodeURIComponent(cursor)}`,
      `limit=2&orderBy=data.rank&sortType=number&order=desc&cursor=${encodeURIComponent(cursor)}`,
      `limit=2&orderBy=updatedAt&sortType=number&order=asc&cursor=${encodeURIComponent(cursor)}`,
      "limit=2&cursor=not-base64!",
      "orderBy=data..bad",
      "orderBy=data.a.b.c.d",
    ]) {
      const response = await fromApp(`${coll}?${query}`, {
        headers: { Cookie: memberCookie },
      });
      expect(response.status).toBe(400);
      expect((await readJson<ErrBox>(response)).error.code).toBe("VALIDATION_FAILED");
    }
  }, 20000);

  it("supports atomic collection batches and idempotent record creation", async () => {
    const coll = "/api/v1/storage/batch-v2/collections/items";
    const jsonHeaders = (cookie: string) => ({
      Cookie: cookie,
      "Content-Type": "application/json",
    });
    const post = (cookie: string, body: unknown) =>
      fromApp(coll, { method: "POST", headers: jsonHeaders(cookie), body: JSON.stringify(body) });
    const seedResponse = await post(adminCookie, { data: { name: "seed", count: 1 } });
    expect(seedResponse.status).toBe(201);
    const seed = (await readJson<OkBox<CollectionRecordDto>>(seedResponse)).data;
    const victimResponse = await post(adminCookie, { data: { name: "victim" } });
    expect(victimResponse.status).toBe(201);
    const victim = (await readJson<OkBox<CollectionRecordDto>>(victimResponse)).data;

    const idemFirst = await post(adminCookie, {
      data: { name: "idem" },
      idempotencyKey: "key-1",
    });
    expect(idemFirst.status).toBe(201);
    const idem = (await readJson<OkBox<CollectionRecordDto>>(idemFirst)).data;
    const idemReplay = await post(adminCookie, {
      data: { name: "idem" },
      idempotencyKey: "key-1",
    });
    expect(idemReplay.status).toBe(200);
    expect((await readJson<OkBox<CollectionRecordDto>>(idemReplay)).data).toMatchObject({
      id: idem.id,
      version: 1,
    });
    const idemConflict = await post(adminCookie, {
      data: { name: "changed" },
      idempotencyKey: "key-1",
    });
    expect(idemConflict.status).toBe(409);
    expect((await readJson<ErrBox>(idemConflict)).error.code).toBe("IDEMPOTENCY_CONFLICT");
    const idemAccessConflict = await post(adminCookie, {
      data: { name: "idem" },
      access: "private",
      idempotencyKey: "key-1",
    });
    expect(idemAccessConflict.status).toBe(409);
    expect((await readJson<ErrBox>(idemAccessConflict)).error.code).toBe("IDEMPOTENCY_CONFLICT");
    const idemOtherUser = await post(memberCookie, {
      data: { name: "idem" },
      idempotencyKey: "key-1",
    });
    expect(idemOtherUser.status).toBe(201);
    expect((await readJson<OkBox<CollectionRecordDto>>(idemOtherUser)).data.id).not.toBe(idem.id);
    const otherCollection = await fromApp("/api/v1/storage/batch-v2/collections/other", {
      method: "POST",
      headers: jsonHeaders(adminCookie),
      body: JSON.stringify({ data: { name: "idem" }, idempotencyKey: "key-1" }),
    });
    expect(otherCollection.status).toBe(201);
    const badIdemKey = await post(adminCookie, {
      data: { name: "bad-key" },
      idempotencyKey: "not valid!",
    });
    expect(badIdemKey.status).toBe(400);

    const listIds = async () =>
      (
        await readJson<OkBox<CollectionRecordDto[]>>(
          await fromApp(`${coll}?limit=100`, { headers: { Cookie: adminCookie } }),
        )
      ).data.map((record) => record.id);
    const beforeRollback = await listIds();
    const batchPath = `${coll}/batch`;
    const rollback = await fromApp(batchPath, {
      method: "POST",
      headers: jsonHeaders(adminCookie),
      body: JSON.stringify({
        operations: [
          { op: "create", data: { name: "rollback" } },
          {
            op: "update",
            id: "00000000-0000-4000-8000-000000000000",
            patch: { name: "missing" },
          },
        ],
      }),
    });
    expect(rollback.status).toBe(404);
    expect((await readJson<ErrBox>(rollback)).error.code).toBe("RESOURCE_NOT_FOUND");
    expect(await listIds()).toEqual(beforeRollback);
    const rollbackCas = await fromApp(batchPath, {
      method: "POST",
      headers: jsonHeaders(adminCookie),
      body: JSON.stringify({
        operations: [
          { op: "create", data: { name: "cas-rollback" } },
          {
            op: "update",
            id: seed.id,
            patch: { count: 2 },
            expectedVersion: 9,
          },
        ],
      }),
    });
    expect(rollbackCas.status).toBe(409);
    expect((await readJson<ErrBox>(rollbackCas)).error.code).toBe("CONFLICT_VERSION");
    expect(await listIds()).toEqual(beforeRollback);

    const success = await fromApp(batchPath, {
      method: "POST",
      headers: jsonHeaders(adminCookie),
      body: JSON.stringify({
        operations: [
          { op: "create", data: { name: "batch-a" }, idempotencyKey: "batch-key" },
          { op: "create", data: { name: "batch-a" }, idempotencyKey: "batch-key" },
          {
            op: "update",
            id: seed.id,
            patch: { count: 2 },
            mode: "shallow_merge",
            expectedVersion: 1,
          },
          { op: "delete", id: victim.id },
        ],
      }),
    });
    expect(success.status).toBe(200);
    const results = (await readJson<OkBox<{ results: Array<Record<string, unknown>> }>>(success))
      .data.results;
    expect(results).toHaveLength(4);
    expect(results[0]).toMatchObject({
      op: "create",
      created: true,
      record: { data: { name: "batch-a" } },
    });
    const batchId = (results[0]!.record as { id: string }).id;
    expect(results[1]).toMatchObject({
      op: "create",
      created: false,
      record: { id: batchId },
    });
    expect(results[2]).toMatchObject({
      op: "update",
      record: { id: seed.id, version: 2, data: { name: "seed", count: 2 } },
    });
    expect(results[3]).toEqual({ op: "delete", id: victim.id, deleted: true });
    const finalList = await readJson<OkBox<CollectionRecordDto[]>>(
      await fromApp(`${coll}?limit=100`, { headers: { Cookie: adminCookie } }),
    );
    expect(finalList.data.some((record) => record.id === victim.id)).toBe(false);
    expect(finalList.data.filter((record) => record.data.name === "batch-a")).toHaveLength(1);
    expect(finalList.data.find((record) => record.id === seed.id)).toMatchObject({
      version: 2,
      data: { name: "seed", count: 2 },
    });
    for (const operations of [[], Array.from({ length: 51 }, () => ({ op: "create", data: {} }))]) {
      const invalidBatch = await fromApp(batchPath, {
        method: "POST",
        headers: jsonHeaders(adminCookie),
        body: JSON.stringify({ operations }),
      });
      expect(invalidBatch.status).toBe(400);
      expect((await readJson<ErrBox>(invalidBatch)).error.code).toBe("VALIDATION_FAILED");
    }
  }, 20000);

  it("streams secured SSE events with private filtering and closes streams on sandbox clear", async () => {
    const coll = "/api/v1/storage/sse-v2/collections/items";
    const readers: Array<{ cancel: () => Promise<void> }> = [];
    const memberRes = await fromApp(`${coll}/events`, { headers: { Cookie: memberCookie } });
    expect(memberRes.status).toBe(200);
    expect(memberRes.headers.get("content-type")).toBe("text/event-stream; charset=utf-8");
    expect(memberRes.headers.get("cache-control")).toBe("private, no-store, no-transform");
    expect(memberRes.headers.get("x-accel-buffering")).toBe("no");
    expect(memberRes.headers.get("referrer-policy")).toBe("no-referrer");
    expect(memberRes.headers.get("x-content-type-options")).toBe("nosniff");
    const memberStream = createSseReader(memberRes);
    readers.push(memberStream);
    const outsiderRes = await fromApp(`${coll}/events`, {
      headers: { Cookie: member2Cookie },
    });
    expect(outsiderRes.status).toBe(200);
    const outsiderStream = createSseReader(outsiderRes);
    readers.push(outsiderStream);
    try {
      const privateRes = await fromApp(coll, {
        method: "POST",
        headers: { Cookie: memberCookie, "Content-Type": "application/json" },
        body: JSON.stringify({ data: { name: "private event" }, access: "private" }),
      });
      expect(privateRes.status).toBe(201);
      const privateId = (await readJson<OkBox<CollectionRecordDto>>(privateRes)).data.id;
      const sharedRes = await fromApp(coll, {
        method: "POST",
        headers: { Cookie: adminCookie, "Content-Type": "application/json" },
        body: JSON.stringify({ data: { name: "shared event" } }),
      });
      expect(sharedRes.status).toBe(201);
      const sharedId = (await readJson<OkBox<CollectionRecordDto>>(sharedRes)).data.id;
      const memberEvent = await memberStream.nextEvent();
      expect(memberEvent).toMatchObject({
        type: "created",
        recordId: privateId,
        version: 1,
      });
      await memberStream.cancel();
      const outsiderEvent = await outsiderStream.nextEvent();
      expect(outsiderEvent).toMatchObject({
        type: "created",
        recordId: sharedId,
        version: 1,
      });
      await outsiderStream.cancel();

      const partitionResponse = await fromApp("/api/v1/sandbox/partitions/sse-sandbox", {
        method: "POST",
        headers: { Cookie: memberCookie },
      });
      expect(partitionResponse.status).toBe(200);
      const partition = (
        await readJson<OkBox<{ partitionKey: string; generation: number }>>(partitionResponse)
      ).data;
      const sandboxHeaders = {
        Cookie: memberCookie,
        "X-Daydream-Caller-Scope": partition.partitionKey,
        "X-Daydream-Sandbox-Gen": "1",
      };
      const sandboxRes = await fromApp(
        `/api/v1/storage/${partition.partitionKey}/collections/items/events`,
        { headers: sandboxHeaders },
      );
      expect(sandboxRes.status).toBe(200);
      const sandboxStream = createSseReader(sandboxRes);
      readers.push(sandboxStream);
      const clearRes = await fromApp(
        `/api/v1/storage/sandbox/sse-sandbox?expectedGeneration=1&opId=${crypto.randomUUID()}`,
        { method: "DELETE", headers: sandboxHeaders },
      );
      expect(clearRes.status).toBe(200);
      expect(await sandboxStream.waitClosed()).toBe(true);
    } finally {
      await Promise.all(readers.map((reader) => reader.cancel()));
    }
  }, 20000);

  it("enforces announce 8 KiB payload cap, rate limit and formal scope refusal", async () => {
    const endpoint = "/api/v1/social/feed/announce";
    const announce = (cookie: string, body: unknown) =>
      fromApp(endpoint, {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
    const payloadOfSize = (bytes: number) => {
      const overhead = Buffer.byteLength(JSON.stringify({ blob: "" }), "utf8");
      return { blob: "x".repeat(bytes - overhead) };
    };
    const capPayload = payloadOfSize(8192);
    expect(Buffer.byteLength(JSON.stringify(capPayload), "utf8")).toBe(8192);
    const atCap = await announce(memberCookie, {
      appSlug: "announce-cap",
      summary: "cap accepted",
      payload: capPayload,
    });
    expect(atCap.status).toBe(201);
    const overCap = await announce(memberCookie, {
      appSlug: "announce-cap",
      summary: "cap rejected",
      payload: payloadOfSize(8193),
    });
    expect(overCap.status).toBe(413);
    expect(await readJson<ErrBox>(overCap)).toMatchObject({
      ok: false,
      error: {
        code: "PAYLOAD_TOO_LARGE",
        details: { sizeBytes: 8193, maxBytes: 8192 },
      },
    });
    for (let index = 0; index < 10; index++) {
      const response = await announce(memberCookie, {
        appSlug: "announce-limit",
        summary: `limit ${index}`,
      });
      expect(response.status).toBe(201);
    }
    const limited = await announce(memberCookie, {
      appSlug: "announce-limit",
      summary: "too many",
    });
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBeTruthy();
    expect(await readJson<ErrBox>(limited)).toMatchObject({
      ok: false,
      error: { code: "RATE_LIMITED" },
    });
    const shellAnnounce = await announce(memberCookie, {
      appSlug: "shell",
      summary: "blocked",
    });
    expect(shellAnnounce.status).toBe(403);
    expect((await readJson<ErrBox>(shellAnnounce)).error.code).toBe("FORBIDDEN_ROLE");
  }, 20000);

  it("guards consents and egress audit with formal scope and isolates per user", async () => {
    const jsonHeaders = (cookie: string) => ({
      Cookie: cookie,
      "Content-Type": "application/json",
    });
    const partitionResponse = await fromApp("/api/v1/sandbox/partitions/consent-sandbox", {
      method: "POST",
      headers: { Cookie: memberCookie },
    });
    expect(partitionResponse.status).toBe(200);
    const partition = (
      await readJson<OkBox<{ partitionKey: string; generation: number }>>(partitionResponse)
    ).data;
    const sandboxScoped = {
      Cookie: memberCookie,
      "X-Daydream-Caller-Scope": partition.partitionKey,
      "X-Daydream-Sandbox-Gen": "1",
    };
    const consentBody = {
      policyHash: "a".repeat(64),
      policySnapshot: { endpoints: [], mode: "initial" },
      decision: "granted",
    };
    for (const [path, headers] of [
      [`/api/v1/miniapps/${partition.partitionKey}/consents`, sandboxScoped],
      [`/api/v1/miniapps/${partition.partitionKey}/egress-audit`, sandboxScoped],
      ["/api/v1/miniapps/shell/consents", { Cookie: memberCookie }],
      ["/api/v1/miniapps/shell/egress-audit", { Cookie: memberCookie }],
    ] as Array<[string, Record<string, string>]>) {
      const response = await fromApp(path, { headers });
      expect(response.status).toBe(403);
      expect((await readJson<ErrBox>(response)).error.code).toBe("FORBIDDEN_ROLE");
    }
    const shellPut = await fromApp("/api/v1/miniapps/shell/consents/net", {
      method: "PUT",
      headers: jsonHeaders(memberCookie),
      body: JSON.stringify(consentBody),
    });
    expect(shellPut.status).toBe(403);
    const sandboxPut = await fromApp(`/api/v1/miniapps/${partition.partitionKey}/consents/net`, {
      method: "PUT",
      headers: { ...sandboxScoped, "Content-Type": "application/json" },
      body: JSON.stringify(consentBody),
    });
    expect(sandboxPut.status).toBe(403);
    const auditBody = {
      endpointId: "vendor",
      origin: "https://api.vendor.test",
      method: "GET",
      statusCode: 200,
      reqBytes: 10,
      resBytes: 20,
      durationMs: 5,
      outcome: "ok",
    };
    const sandboxAudit = await fromApp(`/api/v1/miniapps/${partition.partitionKey}/egress-audit`, {
      method: "POST",
      headers: { ...sandboxScoped, "Content-Type": "application/json" },
      body: JSON.stringify(auditBody),
    });
    expect(sandboxAudit.status).toBe(403);

    const putConsent = await fromApp("/api/v1/miniapps/consent-app/consents/net", {
      method: "PUT",
      headers: jsonHeaders(memberCookie),
      body: JSON.stringify(consentBody),
    });
    expect(putConsent.status).toBe(200);
    const consent = (await readJson<OkBox<Record<string, unknown>>>(putConsent)).data;
    expect(consent).toMatchObject({
      appSlug: "consent-app",
      scope: "net",
      scopeKind: "net",
      decision: "granted",
      policyHash: consentBody.policyHash,
      policySnapshot: consentBody.policySnapshot,
    });
    expect(typeof consent.updatedAt).toBe("string");
    const updateBody = {
      policyHash: "b".repeat(64),
      policySnapshot: { endpoints: [{ id: "vendor" }], mode: "changed" },
      decision: "revoked",
    };
    const updateConsent = await fromApp("/api/v1/miniapps/consent-app/consents/net", {
      method: "PUT",
      headers: jsonHeaders(memberCookie),
      body: JSON.stringify(updateBody),
    });
    expect(updateConsent.status).toBe(200);
    expect((await readJson<OkBox<Record<string, unknown>>>(updateConsent)).data).toMatchObject({
      decision: "revoked",
      policyHash: updateBody.policyHash,
      policySnapshot: updateBody.policySnapshot,
    });
    const memberConsents = await fromApp("/api/v1/miniapps/consent-app/consents", {
      headers: { Cookie: memberCookie },
    });
    expect(memberConsents.status).toBe(200);
    expect((await readJson<OkBox<Array<{ decision: string }>>>(memberConsents)).data).toMatchObject(
      [{ decision: "revoked" }],
    );
    const adminConsents = await fromApp("/api/v1/miniapps/consent-app/consents", {
      headers: { Cookie: adminCookie },
    });
    expect((await readJson<OkBox<unknown[]>>(adminConsents)).data).toEqual([]);
    const allConsents = await fromApp("/api/v1/miniapps/consents", {
      headers: { Cookie: memberCookie },
    });
    expect((await readJson<OkBox<Array<{ appSlug: string }>>>(allConsents)).data).toMatchObject([
      { appSlug: "consent-app" },
    ]);
    for (const badBody of [
      { ...consentBody, decision: "maybe" },
      { ...consentBody, policyHash: "short" },
      { policyHash: "a".repeat(64), decision: "granted" },
      { ...consentBody, policySnapshot: { text: "x".repeat(70000) } },
    ]) {
      const badConsent = await fromApp("/api/v1/miniapps/consent-app/consents/net", {
        method: "PUT",
        headers: jsonHeaders(memberCookie),
        body: JSON.stringify(badBody),
      });
      expect(badConsent.status).toBe(400);
      expect((await readJson<ErrBox>(badConsent)).error.code).toBe("VALIDATION_FAILED");
    }

    const auditCreate = await fromApp("/api/v1/miniapps/consent-app/egress-audit", {
      method: "POST",
      headers: jsonHeaders(memberCookie),
      body: JSON.stringify(auditBody),
    });
    expect(auditCreate.status).toBe(201);
    const audit = (await readJson<OkBox<Record<string, unknown>>>(auditCreate)).data;
    expect(audit).toMatchObject({ appSlug: "consent-app", ...auditBody });
    expect(audit.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
    expect(typeof audit.createdAt).toBe("string");
    const auditList = await fromApp("/api/v1/miniapps/consent-app/egress-audit", {
      headers: { Cookie: memberCookie },
    });
    expect(await readJson<OkBox<Array<{ id: string }>>>(auditList)).toMatchObject({
      ok: true,
      data: [{ id: audit.id }],
    });
    const adminAuditList = await fromApp("/api/v1/miniapps/consent-app/egress-audit", {
      headers: { Cookie: adminCookie },
    });
    expect((await readJson<OkBox<unknown[]>>(adminAuditList)).data).toEqual([]);
    for (const badBody of [
      { ...auditBody, origin: "http://api.vendor.test" },
      { ...auditBody, origin: "https://api.vendor.test/path" },
      { ...auditBody, origin: "https://127.0.0.1" },
      { ...auditBody, endpointId: "Vendor" },
      { ...auditBody, method: "TRACE" },
      { ...auditBody, outcome: "bad outcome" },
      { ...auditBody, responseBody: "secret" },
      { ...auditBody, reqBytes: -1 },
    ]) {
      const badAudit = await fromApp("/api/v1/miniapps/consent-app/egress-audit", {
        method: "POST",
        headers: jsonHeaders(memberCookie),
        body: JSON.stringify(badBody),
      });
      expect(badAudit.status).toBe(400);
      expect((await readJson<ErrBox>(badAudit)).error.code).toBe("VALIDATION_FAILED");
    }
  }, 20000);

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

  it("6. retires comments and reactions while preserving the feed and gated API docs", async () => {
    for (const route of ["reactions/toggle", "comments"]) {
      const res = await fromApp(`/api/v1/social/apps/sample-room-1/${route}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: memberCookie },
        body: "{}",
      });
      expect(res.status).toBe(410);
    }
    const feed = await readJson<OkBox<ActivityEventDto[]>>(
      await fromApp("/api/v1/social/feed", { headers: { Cookie: adminCookie } }),
    );
    expect(feed.data.some((e) => e.eventType === "comment_posted")).toBe(false);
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
            write(
              method,
              url,
              method === "PATCH" ? { [key]: obj(262145), mode: "replace" } : { [key]: obj(262145) },
            ),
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
    const broken = vi.spyOn(StorageQuota.prototype, "finalizeWrite").mockImplementationOnce(() => {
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
    const cancelled = await fromApp(ok.data.url, { headers });
    await cancelled.body!.cancel();
    await vi.waitFor(async () => {
      expect(
        await first(
          dbHandle.db,
          sql`SELECT active_readers FROM physical_blobs WHERE blob_id=${ok.data.id}`,
        ),
      ).toEqual({ active_readers: 0 });
    });
  }, 15000);
});
