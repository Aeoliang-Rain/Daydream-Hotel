import { randomUUID } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sql } from "drizzle-orm";
import { afterAll, beforeAll, expect, it, vi } from "vitest";
import { createApp } from "../app.js";
import { loadConfig } from "../config.js";
import { MIGRATIONS_FOLDER, createDatabase, ensureBootstrapAdmin, first } from "../db/index.js";
import { digest, mac, randomToken } from "../lib/auth.js";
import { isPublicWhitelistedRoute } from "../middlewares/auth-guard.js";
import { Revocations } from "../modules/oidc/revocation.js";
import * as proofs from "../modules/oidc/tokens.js";
import { checkTime, introspect } from "../modules/oidc/tokens.js";
import { StorageQuota } from "../modules/quota/index.js";

const url = new URL(process.env.TEST_DATABASE_URL!);
if (url.hostname !== "127.0.0.1" || url.pathname !== "/daydream_test" || url.search)
  throw Error("Isolated PostgreSQL required");
const root = createDatabase(url.href);
const name = `authority_${randomUUID().replaceAll("-", "")}`;
url.pathname = `/${name}`;
const handle = createDatabase(url.href);
const db = handle.db;
const instanceId = randomUUID();
const userId = randomUUID();
const authDomain = `chat:${instanceId}`;
const config = loadConfig({
  databaseUrl: url.href,
  instanceId,
  appOrigin: "https://app.example.test",
  gitOrigin: "https://git.example.test",
  authOrigin: "https://auth.example.test",
  oidcIssuerUrl: "https://auth.example.test/auth/v1/",
  bootstrapAdminSubject: "operator",
  internalProxySecret: null,
  authSecret: randomToken(),
  rauthyAdminKey: randomToken(),
  verifierToken: randomToken(),
  introspectionSecret: randomToken(),
  isProduction: false,
});
let dir: string;
let q: StorageQuota;
let adminId: string;
const chatPath = (blobId: string) => join(dir, "chat", blobId);
beforeAll(async () => {
  expect(await first(root.db, sql`show server_version_num`)).toMatchObject({
    server_version_num: "170012",
  });
  await root.db.execute(sql`CREATE DATABASE ${sql.identifier(name)}`);
  await handle.migrate();
  await ensureBootstrapAdmin(db, config);
  await ensureBootstrapAdmin(db, config);
  dir = await mkdtemp(join(tmpdir(), "storage-"));
  await mkdir(join(dir, "chat"));
  q = new StorageQuota(db, dir);
  adminId = (await first<{ id: string }>(db, sql`select id from users`))!.id;
  await db.execute(
    sql`INSERT INTO users(id,username,display_name,email,instance_id,oidc_issuer,oidc_subject) VALUES(${userId},'subject','Test','guest@example.test',${instanceId},${config.oidcIssuerUrl},'subject')`,
  );
});
afterAll(async () => {
  await handle.close();
  await root.db.execute(sql`DROP DATABASE IF EXISTS ${sql.identifier(name)}`);
  await root.close();
  if (dir) await rm(dir, { recursive: true, force: true });
});
const input = (name: string) => ({
  instanceId,
  userId,
  authDomain,
  idempotencyKey: name,
  bucket: "chat_media" as const,
  worstCaseFinalBytes: 1,
  worstCaseThumbnailBytes: 20480,
  worstCaseStagingBytes: 24,
});
it("serializes the 52428th pending thumbnail and rejects the 52429th before debiting", async () => {
  await db.execute(
    sql`UPDATE bucket_pool SET thumbs_settled=52427::bigint*20480 WHERE bucket='chat_media'`,
  );
  const result = await Promise.allSettled(
    ["a", "b"].map((key) => db.transaction((tx) => q.reserveBeforeWrite(tx, input(key)))),
  );
  const success = result.filter((x) => x.status === "fulfilled");
  expect(success).toHaveLength(1);
  expect(result.find((x) => x.status === "rejected")?.reason).toMatchObject({
    status: 507,
    code: "THUMBNAIL_QUOTA_EXCEEDED",
  });
  const r = success[0]!.value;
  expect(await first(db, sql`SELECT reserved FROM global_pool`)).toEqual({ reserved: "20481" });
  expect(await db.transaction((tx) => q.reserveBeforeWrite(tx, input(r.idempotencyKey)))).toEqual(
    r,
  );
  expect(await db.transaction((tx) => q.fenceAndDrainWrite(tx, r.receiptId, "timeout"))).toBe(
    "FENCED_DRAINING",
  );
  await expect(
    db.transaction((tx) => q.finalizeWrite(tx, r.receiptId, r.fencingToken, {})),
  ).rejects.toMatchObject({ code: "CONFLICT_VERSION" });
  await db.transaction((tx) => q.confirmDrainedToPendingDelete(tx, r.receiptId, r.fencingToken));
  await expect(
    db.transaction((tx) => q.reserveBeforeWrite(tx, input("pending"))),
  ).rejects.toMatchObject({ status: 507 });
  expect(await q.confirmPhysicalUnlinkAndRelease(r.receiptId)).toEqual({
    settled: true,
    releasedBytes: 20505,
  });
  expect((await q.confirmPhysicalUnlinkAndRelease(r.receiptId)).settled).toBe(false);
  await db.execute(sql`UPDATE bucket_pool SET thumbs_settled=0`);
});
it("binds the original day, protects shared blocks and waits for a remote reader", async () => {
  const r = await db.transaction((tx) =>
    q.reserveBeforeWrite(tx, { ...input("file"), worstCaseThumbnailBytes: 0 }),
  );
  const newDay = new StorageQuota(db, dir, "Pacific/Kiritimati");
  const x = await db.transaction((tx) =>
    newDay.expandReservation(tx, { ...r, additionalOriginalBytes: 2, additionalStagingBytes: 0 }),
  );
  expect(x.accountingDay).toBe(r.accountingDay);
  const blobId = randomUUID();
  const ref = { instanceId, authDomain, refKind: "chat_original" as const, refId: "one", blobId };
  const pin = { ...ref, refKind: "chat_pin" as const, refId: "pin" };
  await writeFile(chatPath(blobId), "abc");
  await db.transaction((tx) =>
    q.finalizeWrite(tx, r.receiptId, r.fencingToken, {
      primaryBlob: {
        blobId,
        contentSha256: digest("abc"),
        actualDiskBytes: 3,
        deduplicatedExistingBlob: false,
        initialRef: ref,
      },
    }),
  );
  await db.transaction((tx) => q.addReference(tx, pin));
  expect(await db.transaction((tx) => q.unlinkReference(tx, ref))).toMatchObject({
    tombstoned: false,
    protectedRefCount: 1,
  });
  expect((await stat(chatPath(blobId))).size).toBe(3);
  const reader = await db.transaction((tx) =>
    newDay.acquireReadLease(tx, instanceId, authDomain, blobId),
  );
  const other = createDatabase(url.href);
  const crashed = new StorageQuota(other.db, dir);
  const abandoned = await other.db.transaction((tx) =>
    crashed.acquireReadLease(tx, instanceId, authDomain, blobId),
  );
  try {
    await q.recover(instanceId);
    expect(
      await first(db, sql`SELECT active_readers FROM physical_blobs WHERE blob_id=${blobId}`),
    ).toEqual({ active_readers: 2 });
  } finally {
    await other.close();
  }
  expect(abandoned!.signal.aborted).toBe(true);
  expect(await db.transaction((tx) => q.unlinkReference(tx, pin))).toMatchObject({
    tombstoned: true,
  });
  expect(
    await db.transaction((tx) => q.acquireReadLease(tx, instanceId, authDomain, blobId)),
  ).toBeNull();
  expect((await q.confirmPhysicalUnlinkAndRelease(blobId)).settled).toBe(false);
  const recovery = new StorageQuota(db, dir);
  await Promise.all([q.recover(instanceId), recovery.recover(instanceId)]);
  expect(
    await first(db, sql`SELECT active_readers FROM physical_blobs WHERE blob_id=${blobId}`),
  ).toEqual({ active_readers: 1 });
  expect((await stat(chatPath(blobId))).size).toBe(3);
  await recovery.releaseReadLease(abandoned!.leaseId);
  await newDay.releaseReadLease(reader!.leaseId);
  await expect(stat(chatPath(blobId))).rejects.toMatchObject({ code: "ENOENT" });
  expect((await q.confirmPhysicalUnlinkAndRelease(blobId)).releasedBytes).toBe(0);
});
it("reaps a lost connection without explicit release and refunds only once, including ENOENT", async () => {
  for (const missing of [false, true]) {
    const blobId = randomUUID();
    const ref = {
      instanceId,
      authDomain,
      refKind: "chat_original" as const,
      refId: blobId,
      blobId,
    };
    const r = await db.transaction((tx) =>
      q.reserveBeforeWrite(tx, { ...input(blobId), worstCaseThumbnailBytes: 0 }),
    );
    await writeFile(chatPath(blobId), "a");
    await db.transaction((tx) =>
      q.finalizeWrite(tx, r.receiptId, r.fencingToken, {
        primaryBlob: {
          blobId,
          contentSha256: digest("a"),
          actualDiskBytes: 1,
          deduplicatedExistingBlob: false,
          initialRef: ref,
        },
      }),
    );
    const h = createDatabase(url.href);
    const node = new StorageQuota(h.db, dir);
    try {
      const lease = await h.db.transaction((tx) =>
        node.acquireReadLease(tx, instanceId, authDomain, blobId),
      );
      expect(lease).toBeTruthy();
      await db.transaction((tx) => q.unlinkReference(tx, ref));
      await q.recover(instanceId);
      expect((await stat(chatPath(blobId))).size).toBe(1);
      expect(await first(db, sql`SELECT pending FROM global_pool`)).toEqual({ pending: "1" });
    } finally {
      await h.close();
    }
    if (missing) await rm(chatPath(blobId));
    const restarted = new StorageQuota(db, dir);
    await Promise.all([q.recover(instanceId), restarted.recover(instanceId)]);
    await restarted.recover(instanceId);
    expect(
      await first(db, sql`SELECT active_readers FROM physical_blobs WHERE blob_id=${blobId}`),
    ).toEqual({ active_readers: 0 });
    await expect(stat(chatPath(blobId))).rejects.toMatchObject({ code: "ENOENT" });
    expect(await first(db, sql`SELECT pending FROM global_pool`)).toEqual({ pending: "0" });
    expect(await first(db, sql`SELECT pending FROM bucket_pool WHERE bucket='chat_media'`)).toEqual(
      { pending: "0" },
    );
    expect((await restarted.confirmPhysicalUnlinkAndRelease(blobId)).releasedBytes).toBe(0);
  }
});
it("subtracts both inflight commitments at the exact physical floor", async () => {
  const disk = async () => ({
    blocks: 1000n,
    bsize: 1n,
    bavail: 175n,
    bfree: 175n,
    files: 0n,
    ffree: 0n,
    type: 0n,
  });
  const service = new StorageQuota(db, dir, "UTC", disk);
  const r = await db.transaction((tx) =>
    service.reserveBeforeWrite(tx, { ...input("floor"), worstCaseThumbnailBytes: 0 }),
  );
  await expect(
    db.transaction((tx) =>
      service.reserveBeforeWrite(tx, {
        ...input("extra"),
        worstCaseThumbnailBytes: 0,
        worstCaseStagingBytes: 0,
      }),
    ),
  ).rejects.toMatchObject({ code: "INSUFFICIENT_STORAGE" });
  await db.transaction((tx) => service.finalizeWrite(tx, r.receiptId, r.fencingToken, {}));
});
it("checks equality before introspection, accepts absent issuer and rejects wrong live data", async () => {
  const sec = Math.floor(Date.now() / 1000);
  expect(() => checkTime(new Date(sec * 1000), sec + 1, sec)).toThrowError(
    expect.objectContaining({ code: "STALE_PRE_DEACTIVATION_PROOF" }),
  );
  const meta = {
    issuer: config.oidcIssuerUrl,
    authorization_endpoint: "",
    token_endpoint: "",
    jwks_uri: "",
    introspection_endpoint: `${config.oidcIssuerUrl}oidc/introspect` as const,
  };
  const base = { active: true, client_id: "daydream-native", sub: "subject", iat: sec };
  const stub = vi.spyOn(globalThis, "fetch");
  try {
    for (const patch of [
      {},
      { iss: "https://other.example.test" },
      { sub: "wrong" },
      { client_id: "daydream-web" },
      { active: false },
      { iat: undefined },
    ]) {
      stub.mockResolvedValueOnce(Response.json({ ...base, ...patch }));
      const res = introspect(config, meta, "proof", "subject", null);
      if (Object.keys(patch).length) await expect(res).rejects.toMatchObject({ status: 401 });
      else await expect(res).resolves.toBeUndefined();
    }
  } finally {
    stub.mockRestore();
  }
});
it("filters snapshot rows, fields and files separately, denies missing resolver and expires access live", async () => {
  const appId = randomUUID();
  await db.execute(sql`INSERT INTO app_identities(local_app_uuid,instance_id,app_slug,trusted_source_id,immutable_upstream_app_id,immutable_repo_id,data_schema)
 VALUES(${appId},${instanceId},'sample','test','1','2','{"fields":{"public":{"delegable":true},"secret":{"delegable":false}}}')`);
  await db.execute(
    sql`INSERT INTO miniapp_records(app_slug,collection,data,created_by,updated_by) VALUES('sample','c','{"public":"ok","secret":"no"}',${adminId},${adminId}),('sample','c','{"public":"other"}',${userId},${userId})`,
  );
  const token = randomToken();
  await db.execute(
    sql`INSERT INTO sessions(user_id,channel,session_epoch,token_digest,expires_at,absolute_expires_at) VALUES(${adminId},'web_cookie',0,${digest(token)},now()+interval '1 day',now()+interval '30 days')`,
  );
  let active = true;
  const app = createApp({
    db,
    config,
    maintainers: {
      verifyLiveMaintainerAccess: async () => ({ isMaintainer: active, immutableRepoId: "2" }),
    },
  });
  const headers = {
    cookie: `__Host-dh_session=${token}`,
    origin: config.appOrigin,
    "X-Daydream-CSRF": mac(config.authSecret, `csrf:${token}`),
    "content-type": "application/json",
  };
  const url = "/api/v1/snapshots";
  const grant = {
    localAppUuid: appId,
    developerUserId: adminId,
    purpose: "debug",
    allowedFields: ["public", "secret"],
    allowedFileIds: [],
    expiresAt: new Date(Date.now() + 50000).toISOString(),
  };
  const request = { method: "POST", headers, body: JSON.stringify(grant) };
  expect((await createApp({ db, config }).request(`${url}/grants`, request)).status).toBe(403);
  const r = await app.request(`${url}/grants`, request);
  expect(r.status).toBe(201);
  const {
    data: { grantId },
  } = (await r.json()) as { data: { grantId: string } };
  const path = `${url}/${grantId}`;
  const get = () => app.request(path, { headers });
  expect(await (await get()).json()).toMatchObject({
    data: { baseline: [{ public: "ok" }], files: [] },
  });
  expect(
    (await app.request(`${path}/copy`, { method: "PUT", headers, body: '[{"public":"change"}]' }))
      .status,
  ).toBe(200);
  expect(await (await get()).json()).toMatchObject({
    data: { baseline: [{ public: "ok" }], copy: [{ public: "change" }] },
  });
  active = false;
  expect((await get()).status).toBe(403);
  active = true;
  expect(
    (await app.request(`${url}/grants/${grantId}`, { method: "DELETE", headers })).status,
  ).toBe(200);
  expect((await get()).status).toBe(403);
});
it("rolls back hook failure and retries uncertain revocations on one pending operation", async () => {
  const s = new Revocations(db, config);
  await s.start();
  s.registerChatRevocationHook(
    {
      async onPrincipalRevoked() {
        throw Error("rollback");
      },
    },
    async () => {},
  );
  await expect(s.deactivate(userId)).rejects.toThrow("rollback");
  expect(await first(db, sql`SELECT status FROM users WHERE id=${userId}`)).toMatchObject({
    status: "active",
  });
  const coordinator = new Revocations(db, config);
  let fault = "auth";
  let enabled = true;
  const checks: string[] = [];
  const mocked = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, options) => {
    const u = new URL(String(input));
    if (fault === "auth") return new Response(null, { status: 401 });
    if (u.pathname.includes("internal/")) {
      checks.push("drain");
      if (fault === "timeout") throw Error("timeout");
      const v = {
        ...Object.fromEntries(u.searchParams),
        targetUserEpoch: Number(u.searchParams.get("targetUserEpoch")),
        oidcSubject: "subject",
        userDisabledInIdp: true,
        activeSessionsCount: fault === "oldVerifier" ? undefined : fault === "dbSession" ? 1 : 0,
        plainRefreshTokensCount: fault === "plain" ? 1 : 0,
        deviceRefreshTokensCount: 0,
        totalActiveRefreshTokensCount: 0,
        verifiedAt: new Date().toISOString(),
      };
      if (fault.startsWith("binding:")) return Response.json({ ...v, [fault.slice(8)]: "wrong" });
      return Response.json({
        ...v,
        ...(fault === "missing"
          ? { plainRefreshTokensCount: undefined }
          : fault === "nonzero"
            ? { deviceRefreshTokensCount: 1 }
            : {}),
      });
    }
    if (u.pathname.includes("/sessions")) {
      checks.push(u.searchParams.get("session_state") ?? "delete");
      return options?.method === "DELETE"
        ? new Response(null)
        : fault === "cursor"
          ? Response.json([{ id: "page", user_id: "other" }], { status: 206 })
          : Response.json(fault === "session" ? [{ id: "late", user_id: "subject" }] : []);
    }
    checks.push("user");
    if (options?.method === "PUT") enabled = false;
    return Response.json({ id: "subject", enabled });
  });
  try {
    let opId = "";
    for (fault of [
      "auth",
      "timeout",
      "binding:opId",
      "binding:instanceId",
      "binding:userId",
      "binding:oidcIssuer",
      "binding:oidcSubject",
      "binding:targetUserEpoch",
      "nonzero",
      "missing",
      "oldVerifier",
      "dbSession",
      "cursor",
      "ok",
    ]) {
      checks.length = 0;
      const r = await coordinator.deactivate(userId);
      opId ||= r.opId;
      expect(r).toMatchObject({ completed: false, opId, targetUserEpoch: "1", forgeReceipt: null });
      if (fault === "ok") {
        expect(r.idpReceipt?.activeRefreshTokensCount).toBe(0);
        const readback = ["drain", "Auth", "Init", "LoggedOut", "Unknown", "user"];
        expect(checks).toEqual(["user", "user", "delete", ...readback, ...readback]);
      } else expect(r.idpReceipt).toBeNull();
      await expect(coordinator.reactivate(userId)).rejects.toMatchObject({ status: 503 });
    }
    // Drift after the first successful sample, while the external adapter is blocked.
    for (const late of ["plain", "nonzero", "enabled", "session", "dbSession"]) {
      coordinator.registerForgeRevocationAdapter({
        async revokeAndVerifyZero(binding) {
          fault = late;
          if (late === "enabled") enabled = true;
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
      fault = "ok";
      expect(await coordinator.deactivate(userId)).toMatchObject({
        opId,
        completed: false,
        idpReceipt: null,
      });
      await expect(coordinator.reactivate(userId)).rejects.toMatchObject({ status: 503 });
    }
  } finally {
    mocked.mockRestore();
  }
});

it("requires explicit legacy bindings, rolls back partial changes and preserves disabled status", async () => {
  const legacyName = `legacy_${randomUUID().replaceAll("-", "")}`;
  const connection = new URL(url.href);
  connection.pathname = `/${legacyName}`;
  await root.db.execute(sql`CREATE DATABASE ${sql.identifier(legacyName)}`);
  const h = createDatabase(connection.href);
  try {
    await h.db.execute(
      sql`CREATE SCHEMA drizzle; CREATE TABLE drizzle.__drizzle_migrations(id serial primary key, hash text not null,created_at bigint)`,
    );
    const journal = JSON.parse(
      await readFile(join(MIGRATIONS_FOLDER, "meta/_journal.json"), "utf8"),
    );
    for (const entry of journal.entries.slice(0, 3)) {
      const source = await readFile(join(MIGRATIONS_FOLDER, `${entry.tag}.sql`), "utf8");
      await h.db.transaction(async (tx) => {
        for (const part of source.split("--> statement-breakpoint"))
          if (part.trim()) await tx.execute(sql.raw(part));
        await tx.execute(
          sql`INSERT INTO drizzle.__drizzle_migrations(hash,created_at) VALUES('legacy',${entry.when})`,
        );
      });
    }
    await h.db.execute(
      sql`INSERT INTO users(id,username,display_name,email,role,is_active) VALUES(${adminId},'operator','Operator','old@example.test','admin',true),(${userId},'guest','Guest','guest@example.test','member',false)`,
    );
    await h.db.execute(
      sql`INSERT INTO sessions(user_id, token, expires_at) VALUES(${adminId}, 'legacy',now()+interval '1 day')`,
    );
    const valid = { [adminId]: "first", [userId]: "second" };
    for (const subjectBindings of [
      JSON.stringify({ [adminId]: "first" }),
      JSON.stringify({ ...valid, [userId]: "first" }),
      JSON.stringify({ ...valid, [userId]: " " }),
      JSON.stringify({ ...valid, [randomUUID()]: "extra" }),
      JSON.stringify({ ...valid, [userId]: 42 }),
      JSON.stringify({ ...valid, [userId]: "bad/path" }),
      `{"${adminId}":"first","${adminId}":"second","${userId}":"third"}`,
    ]) {
      await expect(h.migrate({ ...config, subjectBindings })).rejects.toThrow();
      expect(
        await first(
          h.db,
          sql`SELECT to_regclass('public.accounts')::text AS credentials,(SELECT count(*)::int FROM sessions) AS sessions,(SELECT count(*)::int FROM drizzle.__drizzle_migrations) AS migrations`,
        ),
      ).toEqual({ credentials: "accounts", sessions: 1, migrations: 3 });
    }
    const complete = { ...config, subjectBindings: JSON.stringify(valid) };
    await h.migrate(complete);
    await ensureBootstrapAdmin(h.db, complete);
    await ensureBootstrapAdmin(h.db, config);
    expect(
      await first(
        h.db,
        sql`SELECT status,oidc_subject,oidc_issuer,last_deactivated_at IS NOT NULL AS stamp FROM users WHERE id=${userId}`,
      ),
    ).toMatchObject({
      status: "disabled",
      oidc_subject: "second",
      oidc_issuer: config.oidcIssuerUrl,
      stamp: true,
    });
    expect(await first(h.db, sql`SELECT to_regclass('public.accounts') AS credentials`)).toEqual({
      credentials: null,
    });
  } finally {
    await h.close();
    await root.db.execute(sql`DROP DATABASE ${sql.identifier(legacyName)}`);
  }
});
it("rejects closed registration, consumes a JTI once and rolls back failed admissions", async () => {
  const now = Math.floor(Date.now() / 1000);
  const claims = { sub: "new-subject", iat: now, exp: now + 600, jti: randomUUID() };
  const meta = {
    issuer: config.oidcIssuerUrl,
    authorization_endpoint: "",
    token_endpoint: "",
    jwks_uri: "",
    introspection_endpoint: `${config.oidcIssuerUrl}oidc/introspect` as const,
  };
  const discovery = vi.spyOn(proofs, "discover").mockResolvedValue(meta);
  const verify = vi.spyOn(proofs, "verifyPair").mockResolvedValue({ id: claims, access: claims });
  const live = vi.spyOn(proofs, "introspect").mockResolvedValue();
  try {
    const login = (policy: "open" | "invite_only" | "closed") =>
      createApp({ db, config: { ...config, registrationPolicy: policy } }).request(
        "/api/v1/auth/native/session",
        {
          method: "POST",
          headers: { "content-type": "application/json", "X-Daydream-Client": "native-rust/2" },
          body: JSON.stringify({ instanceId, idToken: "signed-id", accessToken: "signed-access" }),
        },
      );
    try {
      for (const status of ["disabled", "active"]) {
        await db.execute(
          sql`UPDATE users SET status=${status},last_deactivated_at=to_timestamp(${now}) WHERE id=${userId}`,
        );
        for (const [id, access] of [
          [now, now + 1],
          [now + 1, now - 1],
          [now + 1, now + 1],
        ] as const) {
          if (status === "active" && id > now && access > now) continue;
          verify.mockResolvedValueOnce({
            id: { ...claims, sub: "subject", iat: id },
            access: { ...claims, sub: "subject", iat: access },
          });
          const result = await login("closed");
          expect(result.status).toBe(401);
          expect(await result.json()).toMatchObject({
            error: {
              code: id <= now || access <= now ? "STALE_PRE_DEACTIVATION_PROOF" : "AUTH_REQUIRED",
            },
          });
        }
      }
      expect(live).not.toHaveBeenCalled();
    } finally {
      await db.execute(
        sql`UPDATE users SET status='disabled',last_deactivated_at=clock_timestamp() WHERE id=${userId}`,
      );
    }
    expect((await login("closed")).status).toBe(403);
    expect((await login("invite_only")).status).not.toBe(200);
    const pair = await Promise.all([login("open"), login("open")]);
    expect(pair.map((r) => r.status).sort()).toEqual([200, 401]);
    expect(
      await first(
        db,
        sql`SELECT proof_digest FROM consumed_native_oidc_proofs WHERE instance_id=${instanceId} AND proof_digest=${`jti:${claims.jti}`}`,
      ),
    ).toBeTruthy();
    expect(await pair.find((r) => r.status === 401)?.json()).toMatchObject({
      error: { code: "NATIVE_PROOF_REPLAYED" },
    });
  } finally {
    discovery.mockRestore();
    verify.mockRestore();
    live.mockRestore();
  }
});
it("checks target hint during atomic web invite redemption and prevents concurrent reuse", async () => {
  const token = randomToken();
  const target = "invited";
  await db.execute(
    sql`INSERT INTO invites(instance_id,token_digest,created_by,target_hint,purpose,expires_at) VALUES(${instanceId},${digest(token)},${adminId},${target},'demo',now()+interval '1 hour')`,
  );
  const app = createApp({
    db,
    config: { ...config, registrationPolicy: "invite_only", webClientSecret: randomToken() },
  });
  const meta = {
    issuer: config.oidcIssuerUrl,
    authorization_endpoint: "https://auth.example.test/auth/v1/oidc/authorize",
    token_endpoint: "",
    jwks_uri: "",
    introspection_endpoint: `${config.oidcIssuerUrl}oidc/introspect` as const,
  };
  const discovery = vi.spyOn(proofs, "discover").mockResolvedValue(meta);
  const now = Math.floor(Date.now() / 1000);
  const claims = { sub: "other", iat: now, exp: now + 600 };
  const verify = vi.spyOn(proofs, "verifyPair").mockResolvedValue({ id: claims, access: claims });
  const exchange = vi
    .spyOn(proofs, "request")
    .mockResolvedValue({ id_token: "id", access_token: "access" });
  const redeem = async () => {
    const t = await app.request("/api/v1/auth/oidc/login", {
      method: "POST",
      headers: { Origin: config.platformOrigin, "Content-Type": "application/json" },
      body: JSON.stringify({ invite: token }),
    });
    const url = ((await t.json()) as { data: { url: string } }).data.url;
    expect(url).not.toContain(token);
    const state = new URL(url).searchParams.get("state");
    const cookie = t.headers.get("set-cookie")!.split(";")[0]!;
    return app.request(`/api/v1/auth/oidc/callback?state=${state}&code=valid`, {
      headers: { cookie },
    });
  };
  try {
    expect(await (await redeem()).json()).toMatchObject({
      error: { code: "INVITE_TARGET_MISMATCH" },
    });
    claims.sub = target;
    const attempts = await Promise.all([redeem(), redeem()]);
    expect(attempts.filter((r) => r.status === 303)).toHaveLength(1);
    expect(await attempts.find((r) => r.status !== 303)?.json()).toMatchObject({
      error: { code: "INVITE_TARGET_MISMATCH" },
    });
    expect(
      await first(
        db,
        sql`SELECT count(*)::int AS n FROM sessions s JOIN users u ON s.user_id=u.id WHERE u.oidc_subject=${target}`,
      ),
    ).toEqual({ n: 1 });
  } finally {
    discovery.mockRestore();
    verify.mockRestore();
    exchange.mockRestore();
  }
});

it("binds a single-use invitation to verified mail and requests only an unprivileged identity", async () => {
  const token = randomToken();
  await db.execute(
    sql`INSERT INTO sessions(user_id,channel,session_epoch,token_digest,expires_at,absolute_expires_at) VALUES(${adminId},'web_cookie',0,${digest(token)},now()+interval '1 hour',now()+interval '1 hour')`,
  );
  const app = createApp({
    db,
    config: {
      ...config,
      registrationPolicy: "invite_only",
      inviteCreateKey: `creator$${"X".repeat(64)}`,
    },
  });
  const headers = {
    Cookie: `__Host-dh_session=${token}`,
    Origin: config.appOrigin,
    "X-Daydream-CSRF": mac(config.authSecret, `csrf:${token}`),
    "Content-Type": "application/json",
  };
  const email = "new@example.test";
  const delivery = vi
    .spyOn(globalThis, "fetch")
    .mockResolvedValue(new Response("{}", { status: 200 }));
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    sub: randomUUID(),
    email,
    email_verified: false,
    iat: now,
    exp: now + 600,
    jti: randomUUID(),
  };
  const discovery = vi.spyOn(proofs, "discover").mockResolvedValue({
    issuer: config.oidcIssuerUrl,
    authorization_endpoint: "",
    token_endpoint: "",
    jwks_uri: "",
    introspection_endpoint: `${config.oidcIssuerUrl}oidc/introspect` as const,
  });
  const pair = vi.spyOn(proofs, "verifyPair").mockResolvedValue({ id: claims, access: claims });
  const introspection = vi.spyOn(proofs, "introspect").mockResolvedValue();
  try {
    const result = await app.request("/api/v1/invites", {
      method: "POST",
      headers,
      body: JSON.stringify({
        targetHint: "email:New@example.test",
        purpose: "new user",
        activate: true,
      }),
    });
    expect(result.status).toBe(201);
    const { data } = (await result.json()) as {
      data: { activation: string; code: string; targetHint: string };
    };
    expect(data.activation).toBe("requested");
    expect(data.targetHint).not.toContain(email);
    expect(delivery).toHaveBeenCalledOnce();
    expect(JSON.parse(String(delivery.mock.calls[0]?.[1]?.body))).toEqual({
      roles: [],
      language: "zh",
      email,
    });
    const login = () =>
      app.request("/api/v1/auth/native/session", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Daydream-Client": "native-rust/2" },
        body: JSON.stringify({
          instanceId,
          idToken: "signed",
          accessToken: "access",
          invite: data.code,
        }),
      });
    expect((await login()).status).toBe(403);
    claims.email_verified = true;
    expect((await login()).status).toBe(200);
    expect((await login()).status).not.toBe(200);
  } finally {
    introspection.mockRestore();
    pair.mockRestore();
    discovery.mockRestore();
    delivery.mockRestore();
  }
});
it("returns SANDBOX_RESET when a sandbox generation is stale or cleared", async () => {
  const token = randomToken();
  await db.execute(
    sql`INSERT INTO sessions(user_id,channel,session_epoch,token_digest,expires_at,absolute_expires_at) VALUES(${adminId},'web_cookie',0,${digest(token)},now()+interval '1 hour',now()+interval '1 hour')`,
  );
  const app = createApp({ db, config });
  const headers = {
    Cookie: `__Host-dh_session=${token}`,
    Origin: config.appOrigin,
    "X-Daydream-CSRF": mac(config.authSecret, `csrf:${token}`),
    "Content-Type": "application/json",
  };
  const partitionResponse = await app.request("/api/v1/sandbox/partitions/authority-sandbox", {
    method: "POST",
    headers,
  });
  expect(partitionResponse.status).toBe(200);
  const partition = (
    (await partitionResponse.json()) as {
      data: { partitionKey: string; generation: number };
    }
  ).data;
  expect(partition.generation).toBe(1);
  const scopedHeaders = {
    ...headers,
    "X-Daydream-Caller-Scope": partition.partitionKey,
    "X-Daydream-Sandbox-Gen": "1",
  };
  const kvPath = `/api/v1/storage/${partition.partitionKey}/kv/stale`;
  const current = await app.request(kvPath, {
    method: "PUT",
    headers: scopedHeaders,
    body: JSON.stringify({ value: 1 }),
  });
  expect(current.status).toBe(200);
  const stale = await app.request(kvPath, {
    method: "PUT",
    headers: { ...scopedHeaders, "X-Daydream-Sandbox-Gen": "2" },
    body: JSON.stringify({ value: 2 }),
  });
  expect(stale.status).toBe(409);
  expect(await stale.json()).toMatchObject({ ok: false, error: { code: "SANDBOX_RESET" } });
  const staleClear = await app.request(
    `/api/v1/storage/sandbox/authority-sandbox?expectedGeneration=2&opId=${randomUUID()}`,
    {
      method: "DELETE",
      headers: { ...scopedHeaders, "X-Daydream-Sandbox-Gen": "2" },
    },
  );
  expect(staleClear.status).toBe(409);
  expect(await staleClear.json()).toMatchObject({ ok: false, error: { code: "SANDBOX_RESET" } });
  const cleared = await app.request(
    `/api/v1/storage/sandbox/authority-sandbox?expectedGeneration=1&opId=${randomUUID()}`,
    { method: "DELETE", headers: scopedHeaders },
  );
  expect(cleared.status).toBe(200);
  const oldGenerationRead = await app.request(kvPath, { headers: scopedHeaders });
  expect(oldGenerationRead.status).toBe(409);
  expect(await oldGenerationRead.json()).toMatchObject({
    ok: false,
    error: { code: "SANDBOX_RESET" },
  });
});

it("exposes only the two exact source GET routes", () => {
  for (const path of ["/api/v1/meta/source", "/api/v1/meta/source/archive"]) {
    expect(isPublicWhitelistedRoute("GET", path)).toBe(true);
    for (const method of ["HEAD", "POST", "DELETE", "PUT"])
      expect(isPublicWhitelistedRoute(method, path)).toBe(false);
    for (const extra of ["/", "/other", ".json"])
      expect(isPublicWhitelistedRoute("GET", path + extra)).toBe(false);
  }
});
