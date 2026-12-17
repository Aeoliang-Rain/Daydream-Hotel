import { createHash, randomUUID } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sql } from "drizzle-orm";
import { Hono } from "hono";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { createApp } from "../app.js";
import { type AppConfig, loadConfig } from "../config.js";
import { createDatabase, ensureBootstrapAdmin, first, rows } from "../db/index.js";
import { digest, mac, randomToken, sessionCookie, transactionCookie } from "../lib/auth.js";
import { AppException, fail } from "../lib/http.js";
import { forgeRoutes } from "../modules/forgejo/access.js";
import type { ForgeClient } from "../modules/forgejo/client.js";
import { StorageQuota } from "../modules/quota/index.js";
import type { ActiveSession, ApiEnv, SessionUser } from "../types.js";

const oidcMock = vi.hoisted(() => ({ subject: "" }));

vi.mock("../modules/oidc/tokens.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../modules/oidc/tokens.js")>();
  return {
    ...actual,
    discover: vi.fn(async (config: AppConfig) => ({
      issuer: config.oidcIssuerUrl,
      authorization_endpoint: "https://auth.example.test/authorize",
      token_endpoint: "https://auth.example.test/token",
      jwks_uri: "https://auth.example.test/jwks",
      introspection_endpoint: `${config.oidcIssuerUrl}oidc/introspect`,
    })),
    request: vi.fn(async () => ({ id_token: "id-token", access_token: "access-token" })),
    verifyPair: vi.fn(
      async (_meta: unknown, _client: string, _id: string, _access: string, nonce?: string) => {
        const iat = Math.floor(Date.now() / 1000);
        return {
          id: { sub: oidcMock.subject, iat, exp: iat + 300, nonce },
          access: { sub: oidcMock.subject, iat, exp: iat + 300 },
        };
      },
    ),
  };
});

const external = process.env.TEST_DATABASE_URL ? new URL(process.env.TEST_DATABASE_URL) : null;
if (
  external &&
  (external.hostname !== "127.0.0.1" || external.pathname !== "/daydream_test" || external.search)
)
  throw Error("Isolated PostgreSQL required");
const root = external ? createDatabase(external.href) : null;
const databaseName = external ? `v120r4_${randomUUID().replaceAll("-", "")}` : null;
if (external) external.pathname = `/${databaseName}`;
const handle = createDatabase(external?.href ?? "pglite://memory");
const db = handle.db;
const config = loadConfig({
  databaseUrl: external?.href ?? "pglite://memory",
  instanceId: randomUUID(),
  appOrigin: "https://app.example.test",
  gitOrigin: "https://git.example.test",
  authOrigin: "https://auth.example.test",
  oidcIssuerUrl: "https://auth.example.test/auth/v1/",
  webClientSecret: randomToken(),
  authSecret: randomToken(),
  verifierToken: "",
  bootstrapAdminSubject: "r4-admin-subject",
  bootstrapAdminUsername: "admin",
  registrationPolicy: "closed",
  isProduction: false,
  internalProxySecret: null,
});

let dir = "";
let quota: StorageQuota;
let app: ReturnType<typeof createApp>;
let adminId = "";
let adminSession: { id: string; token: string };

async function seedUser(subject: string) {
  const id = randomUUID();
  const suffix = randomUUID().replaceAll("-", "").slice(0, 10);
  const username = `u_${suffix}`;
  await db.execute(
    sql`INSERT INTO users(id,username,display_name,email,instance_id,oidc_issuer,oidc_subject,role,status)
 VALUES(${id},${username},${`User ${suffix}`},${`${suffix}@example.test`},${config.instanceId},${config.oidcIssuerUrl},${subject},'member','active')`,
  );
  return { id, subject, username };
}

async function seedSession(userId: string, channel: "web_cookie" | "native_rust") {
  const id = randomUUID();
  const token = randomToken();
  await db.execute(
    sql`INSERT INTO sessions(id,user_id,channel,session_epoch,token_digest,expires_at,absolute_expires_at)
 VALUES(${id},${userId},${channel},0,${digest(token)},clock_timestamp()+interval '1 day',clock_timestamp()+interval '7 days')`,
  );
  return { id, token };
}

async function seedTicket(
  session: { id: string },
  user: { id: string },
  options: { expired?: boolean; login?: string } = {},
) {
  const ticket = randomToken();
  const hash = createHash("sha256").update(ticket).digest("hex");
  const expires = new Date(Date.now() + (options.expired ? -60_000 : 60_000));
  await db.execute(
    sql`INSERT INTO forge_window_tickets(ticket_hash,instance_id,user_id,session_id,authz_epoch,login,expires_at)
 VALUES(${hash},${config.instanceId},${user.id},${session.id},0,${options.login ?? "member_alpha"},${expires})`,
  );
  return { ticket, hash };
}

async function counts(table: "sessions" | "forge_window_tickets", value: string) {
  const row =
    table === "sessions"
      ? await first<{ n: number }>(
          db,
          sql`SELECT count(*)::int AS n FROM sessions WHERE user_id=${value}`,
        )
      : await first<{ n: number }>(
          db,
          sql`SELECT count(*)::int AS n FROM forge_window_tickets WHERE session_id=${value}`,
        );
  return Number(row?.n ?? 0);
}

function forgeApp(
  ensurePrincipalUser: ReturnType<typeof vi.fn>,
  user: { id: string; username: string; subject: string },
  session: { id: string; token: string },
  login = "member_alpha",
) {
  const fakeClient = {
    config: { instanceId: config.instanceId, gitOrigin: config.gitOrigin, oidcSourceId: 5 },
    ensurePrincipalUser,
  } as unknown as ForgeClient;
  const contextUser: SessionUser = {
    id: user.id,
    username: user.username,
    displayName: user.username,
    avatarFileId: null,
    role: "member",
    status: "active",
    authzRevocationEpoch: 0n,
    oidcSubject: user.subject,
    createdAt: new Date(),
  };
  const contextSession: ActiveSession = {
    id: session.id,
    expiresAt: new Date(Date.now() + 3600_000),
    channel: "native_rust",
  };
  const routeApp = new Hono<ApiEnv>();
  routeApp.onError((error, c) => {
    if (error instanceof AppException) return fail(c, error.code, error.message, error.details);
    throw error;
  });
  routeApp.use("*", async (c, next) => {
    c.set("db", db);
    c.set("config", config);
    c.set("user", contextUser);
    c.set("session", contextSession);
    await next();
  });
  routeApp.route(
    "/api/v1",
    forgeRoutes(db, fakeClient, (() => {
      throw new Error("allocate is not used by window-ticket");
    }) as never),
  );
  const call = () =>
    routeApp.request("/api/v1/forgejo/window-ticket", {
      method: "POST",
      headers: {
        authorization: `Bearer ${session.token}`,
        "x-daydream-client": "native-rust/2",
      },
    });
  return { login, call };
}

async function seedTombstonedBlob(
  blobId: string,
  bucket: "user_files" | "app_packages",
  storagePath: string,
) {
  await db.execute(
    sql`INSERT INTO physical_blobs(blob_id,instance_id,auth_domain,bucket,storage_path,content_sha256,byte_length,thumbnail,total_ref_count,protected_ref_count,active_readers,tombstoned)
 VALUES(${blobId},${config.instanceId},'r4',${bucket},${storagePath},${"a".repeat(64)},4,false,0,0,0,true)`,
  );
  await db.execute(sql`INSERT INTO pending_physical_deletes(blob_id) VALUES(${blobId})`);
}

beforeAll(async () => {
  if (root) {
    const version = await first<{ server_version_num: string }>(
      root.db,
      sql`show server_version_num`,
    );
    expect(version).toMatchObject({ server_version_num: "170012" });
    await root.db.execute(sql`CREATE DATABASE ${sql.identifier(databaseName!)}`);
  }
  await handle.migrate(config);
  await ensureBootstrapAdmin(db, config);
  dir = await mkdtemp(join(tmpdir(), "v120-r4-"));
  quota = new StorageQuota(db, dir);
  app = createApp({ db, config, quota });
  adminId = (await first<{ id: string }>(db, sql`SELECT id FROM users WHERE role='admin'`))!.id;
  adminSession = await seedSession(adminId, "web_cookie");
});

afterAll(async () => {
  await handle.close();
  if (dir) await rm(dir, { recursive: true, force: true });
  if (root) {
    try {
      // PostgreSQL can still be processing the last Terminate after pool.end().
      // A normal DROP waits for disconnects and reports any leaked client.
      await root.db.execute(sql`DROP DATABASE IF EXISTS ${sql.identifier(databaseName!)}`);
    } finally {
      await root.close();
    }
  }
});

describe("v120 R4 window ticket lifecycle", () => {
  it("removes tickets when a session is deleted directly through the foreign key", async () => {
    const user = await seedUser(`cascade-${randomUUID()}`);
    const session = await seedSession(user.id, "native_rust");
    await seedTicket(session, user, { expired: true });
    expect(await counts("forge_window_tickets", session.id)).toBe(1);
    await db.execute(sql`DELETE FROM sessions WHERE id=${session.id}`);
    expect(await counts("sessions", user.id)).toBe(0);
    expect(await counts("forge_window_tickets", session.id)).toBe(0);
  });

  it("logout deletes both the session and its window tickets", async () => {
    const user = await seedUser(`logout-${randomUUID()}`);
    const session = await seedSession(user.id, "native_rust");
    const ticket = await seedTicket(session, user);
    const response = await app.request("/api/v1/auth/logout", {
      method: "POST",
      headers: {
        authorization: `Bearer ${session.token}`,
        "x-daydream-client": "native-rust/2",
      },
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ ok: true });
    expect(await counts("sessions", user.id)).toBe(0);
    expect(await counts("forge_window_tickets", session.id)).toBe(0);
    const ticketRow = await first<{ n: number }>(
      db,
      sql`SELECT count(*)::int AS n FROM forge_window_tickets WHERE ticket_hash=${ticket.hash}`,
    );
    expect(ticketRow?.n).toBe(0);
  });

  it("web re-login removes the previous session and its tickets", async () => {
    const subject = `relogin-${randomUUID()}`;
    const user = await seedUser(subject);
    const previous = await seedSession(user.id, "web_cookie");
    await seedTicket(previous, user, { expired: true });
    const state = randomToken();
    const binding = randomToken();
    const nonce = randomToken();
    await db.execute(
      sql`INSERT INTO oidc_transactions(state_digest,binding_digest,instance_id,oidc_issuer,nonce,expires_at)
 VALUES(${digest(state)},${digest(binding)},${config.instanceId},${config.oidcIssuerUrl},${nonce},clock_timestamp()+interval '60 seconds')`,
    );
    oidcMock.subject = subject;
    const response = await app.request(
      `/api/v1/auth/oidc/callback?state=${encodeURIComponent(state)}&code=test-code`,
      {
        headers: {
          cookie: `${sessionCookie}=${previous.token}; ${transactionCookie}=${binding}`,
        },
      },
    );
    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe("/");
    expect(response.headers.get("set-cookie") ?? "").toContain(`${sessionCookie}=`);
    const sessions = await rows<{ id: string; channel: string }>(
      db,
      sql`SELECT id,channel FROM sessions WHERE user_id=${user.id}`,
    );
    expect(sessions).toHaveLength(1);
    expect(sessions[0]?.id).not.toBe(previous.id);
    expect(sessions[0]?.channel).toBe("web_cookie");
    expect(await counts("forge_window_tickets", previous.id)).toBe(0);
    const tx = await first<{ n: number }>(
      db,
      sql`SELECT count(*)::int AS n FROM oidc_transactions WHERE state_digest=${digest(state)}`,
    );
    expect(tx?.n).toBe(0);
  });

  it("deactivation removes sessions and tickets and reports incomplete revocation", async () => {
    const user = await seedUser(`deactivate-${randomUUID()}`);
    const web = await seedSession(user.id, "web_cookie");
    const native = await seedSession(user.id, "native_rust");
    await seedTicket(web, user);
    await seedTicket(native, user, { expired: true });
    const response = await app.request(`/api/v1/admin/users/${user.id}/deactivate`, {
      method: "POST",
      headers: {
        cookie: `${sessionCookie}=${adminSession.token}`,
        origin: config.platformOrigin,
        "x-daydream-csrf": mac(config.authSecret, `csrf:${adminSession.token}`),
      },
    });
    expect(response.status).toBe(503);
    expect(await response.json()).toMatchObject({
      ok: false,
      error: { code: "REVOCATION_INCOMPLETE" },
    });
    const userRow = await first<{ status: string }>(
      db,
      sql`SELECT status FROM users WHERE id=${user.id}`,
    );
    expect(userRow?.status).toBe("disabled");
    expect(await counts("sessions", user.id)).toBe(0);
    const tickets = await first<{ n: number }>(
      db,
      sql`SELECT count(*)::int AS n FROM forge_window_tickets WHERE user_id=${user.id}`,
    );
    expect(tickets?.n).toBe(0);
  });
});

describe("v120 R4 window ticket principal mapping", () => {
  it("creates the first principal mapping in the window-ticket transaction", async () => {
    const user = await seedUser(`first-${randomUUID()}`);
    const session = await seedSession(user.id, "native_rust");
    const ensure = vi.fn(async () => ({ id: "9001", login: "member_alpha" }));
    const { call } = forgeApp(ensure, user, session, "member_alpha");
    const response = await call();
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      ok: true;
      data: { ticket: string; expiresAt: string };
    };
    expect(body.ok).toBe(true);
    expect(body.data.ticket).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(new Date(body.data.expiresAt).getTime()).toBeGreaterThan(Date.now() + 30_000);
    expect(ensure).toHaveBeenCalledTimes(1);
    expect(ensure).toHaveBeenCalledWith(
      expect.objectContaining({
        instanceId: config.instanceId,
        userId: user.id,
        username: user.username,
        oidcSubject: user.subject,
        oidcSourceId: 5,
      }),
    );
    const principal = await first<{ forgeId: string; login: string }>(
      db,
      sql`SELECT forge_id::text AS "forgeId",login FROM forge_principals WHERE instance_id=${config.instanceId} AND user_id=${user.id}`,
    );
    expect(principal).toEqual({ forgeId: "9001", login: "member_alpha" });
    const ticketRows = await rows<{ ticketHash: string }>(
      db,
      sql`SELECT ticket_hash AS "ticketHash" FROM forge_window_tickets WHERE session_id=${session.id}`,
    );
    expect(ticketRows).toHaveLength(1);
    expect(ticketRows[0]?.ticketHash).toBe(
      createHash("sha256").update(body.data.ticket).digest("hex"),
    );

    const second = await call();
    expect(second.status).toBe(200);
    const secondBody = (await second.json()) as { data: { ticket: string } };
    expect(secondBody.data.ticket).not.toBe(body.data.ticket);
    expect(ensure).toHaveBeenCalledTimes(1);
    const after = await rows<{ ticketHash: string }>(
      db,
      sql`SELECT ticket_hash AS "ticketHash" FROM forge_window_tickets WHERE session_id=${session.id}`,
    );
    expect(after).toHaveLength(1);
    expect(after[0]?.ticketHash).toBe(
      createHash("sha256").update(secondBody.data.ticket).digest("hex"),
    );
  });

  it("serializes concurrent first tickets and stores one principal and ticket", async () => {
    const user = await seedUser(`concurrent-${randomUUID()}`);
    const session = await seedSession(user.id, "native_rust");
    const ensure = vi.fn(async () => {
      await new Promise((resolve) => setTimeout(resolve, 25));
      return { id: "9002", login: "member_beta" };
    });
    const { call } = forgeApp(ensure, user, session, "member_beta");
    const responses = await Promise.all([call(), call()]);
    expect(responses.map((response) => response.status)).toEqual([200, 200]);
    expect(ensure).toHaveBeenCalledTimes(1);
    const principalRows = await first<{ n: number }>(
      db,
      sql`SELECT count(*)::int AS n FROM forge_principals WHERE instance_id=${config.instanceId} AND user_id=${user.id}`,
    );
    expect(principalRows?.n).toBe(1);
    expect(await counts("forge_window_tickets", session.id)).toBe(1);
  });
});

describe("v120 R4 window ticket consumption", () => {
  it("consumes a ticket once and rejects replays and expired tickets", async () => {
    const user = await seedUser(`consume-${randomUUID()}`);
    const session = await seedSession(user.id, "native_rust");
    await db.execute(
      sql`INSERT INTO forge_principals(instance_id,user_id,login,forge_id)
 VALUES(${config.instanceId},${user.id},'member_consume',9003)`,
    );
    const forge = {
      internal: () => true,
      client: {
        config: {
          instanceId: config.instanceId,
          gitOrigin: config.gitOrigin,
          oidcSourceId: 5,
        },
      },
      coordinator: {
        db,
        client: { config: { instanceId: config.instanceId } },
        signer: { pin: undefined },
      },
      sources: [],
      gateway: {},
      allocate: () => {
        throw new Error("allocate is not used by window consumption");
      },
    } as unknown as NonNullable<Parameters<typeof createApp>[0]["forge"]>;
    const consumer = createApp({ db, config, quota, forge });
    const ticket = await seedTicket(session, user, { login: "member_consume" });
    const consume = (value: string) =>
      consumer.request("/internal/forgejo/window-auth", {
        method: "POST",
        headers: { "x-forgejo-login-ticket": value },
      });
    const responses = await Promise.all([consume(ticket.ticket), consume(ticket.ticket)]);
    const statuses = responses.map((response) => response.status).sort((a, b) => a - b);
    expect(statuses).toEqual([204, 401]);
    const success = responses.find((response) => response.status === 204)!;
    expect(success.headers.get("x-forgejo-user")).toBe("member_consume");
    expect(await consume(ticket.ticket)).toMatchObject({ status: 401 });
    expect(await counts("forge_window_tickets", session.id)).toBe(0);

    const expired = await seedTicket(session, user, {
      expired: true,
      login: "member_consume",
    });
    expect((await consume(expired.ticket)).status).toBe(401);
    expect(await counts("forge_window_tickets", session.id)).toBe(0);
  });
});

describe("v120 R4 quota physical deletion validation", () => {
  it("rejects malformed user_files and app_packages paths before resolving storage", async () => {
    const userBlob = `blob_${randomUUID().replaceAll("-", "")}`;
    const packageBlob = `blob_${randomUUID().replaceAll("-", "")}`;
    await seedTombstonedBlob(userBlob, "user_files", "../escape-user");
    await seedTombstonedBlob(packageBlob, "app_packages", "../escape-package");
    await expect(quota.confirmPhysicalUnlinkAndRelease(userBlob)).rejects.toMatchObject({
      code: "CONFLICT_VERSION",
    });
    await expect(quota.confirmPhysicalUnlinkAndRelease(packageBlob)).rejects.toMatchObject({
      code: "CONFLICT_VERSION",
    });
    const pending = await first<{ n: number }>(
      db,
      sql`SELECT count(*)::int AS n FROM pending_physical_deletes WHERE blob_id IN (${userBlob},${packageBlob}) AND settled_at IS NULL`,
    );
    expect(pending?.n).toBe(2);
  });
});
