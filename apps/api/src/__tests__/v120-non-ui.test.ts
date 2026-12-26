import { createHash, randomUUID } from "node:crypto";
import { type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import type {
  CatalogRootKeyPin,
  CreateMiniAppRepoRequest,
  CreateMiniAppRepoResponse,
  ErrorCode,
  StorageQuotaService,
} from "@daydream/contracts";
import { OpenAPIHono } from "@hono/zod-openapi";
import pg from "pg";
import { afterEach, describe, expect, it, vi } from "vitest";
import { WebSocket } from "ws";
import { createApp } from "../app.js";
import { type AppConfig, loadConfig } from "../config.js";
import type { AppDatabase } from "../db/index.js";
import { mac, randomToken, sessionCookie } from "../lib/auth.js";
import { AppException, fail } from "../lib/http.js";
import { mountChat } from "../modules/chat/index.js";
import type { Services as ChatServices, Tx } from "../modules/chat/state.js";
import { attachChat } from "../modules/chat/ws.js";
import { forgeRoutes } from "../modules/forgejo/access.js";
import { ForgeClient, type ForgeSettings } from "../modules/forgejo/client.js";
import type { Principal } from "../modules/forgejo/common.js";
import { createOidcModule } from "../modules/oidc/index.js";
import type { ActiveSession, ApiEnv, SessionUser } from "../types.js";

const instanceId = "be62a173-c47a-4cff-a05a-0e95999a63bf";
const userId = "11111111-1111-4111-8111-111111111111";
const authSecret = "integration-test-high-entropy-secret-32-bytes";
const testOrigin = "https://app.example.test";
const gitOrigin = "https://git.example.test";

function testConfig(overrides: Partial<AppConfig> = {}) {
  return loadConfig({
    isProduction: false,
    appOrigin: testOrigin,
    platformOrigin: testOrigin,
    gitOrigin,
    authOrigin: "https://auth.example.test",
    oidcIssuerUrl: "https://auth.example.test/auth/v1/",
    instanceId,
    internalProxySecret: null,
    authSecret,
    databaseUrl: "postgres://member:fixture@127.0.0.1:1/test",
    bootstrapAdminUsername: "admin",
    registrationPolicy: "closed",
    singleOriginNative: false,
    enableApiDocs: false,
    uploadDir: "./data/uploads-test",
    ...overrides,
  });
}

function makeUser(): SessionUser {
  return {
    id: userId,
    username: "member_alpha",
    displayName: "Member",
    avatarFileId: null,
    role: "member",
    status: "active",
    authzRevocationEpoch: 0n,
    oidcSubject: "member-subject",
    createdAt: new Date(),
  };
}

function makeSession(
  channel: ActiveSession["channel"],
  expiresAt = new Date(Date.now() + 3600000),
): ActiveSession {
  return {
    id: "22222222-2222-4222-8222-222222222222",
    expiresAt,
    channel,
  };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("instance catalog metadata", () => {
  it("exposes only the read-only catalog public key pin when enabled", async () => {
    const key = Buffer.alloc(32, 7);
    const pin: CatalogRootKeyPin = {
      kid: "catalog-2026-01",
      publicKeyBase64: key.toString("base64"),
      sha256Fingerprint: createHash("sha256").update(key).digest("hex"),
    };
    const config = testConfig({
      webClientSecret: "W".repeat(64),
      introspectionSecret: "I".repeat(64),
      rauthyAdminKey: "R".repeat(64),
      verifierToken: "V".repeat(64),
    });
    const app = new OpenAPIHono<ApiEnv>();
    app.use("*", async (c, next) => {
      c.set("config", config);
      await next();
    });
    app.route("/api/v1", createOidcModule({ catalogPin: pin }));
    const response = await app.request("/api/v1/auth/instance");
    expect(response.status).toBe(200);
    const text = await response.text();
    expect(JSON.parse(text)).toEqual({
      ok: true,
      data: {
        instanceId,
        services: {
          platformOrigin: testOrigin,
          gitOrigin,
          authOrigin: "https://auth.example.test",
        },
        oidcIssuerUrl: "https://auth.example.test/auth/v1/",
        registrationPolicy: "closed",
        catalog: { enabled: true, rootPublicKey: pin },
      },
    });
    for (const secret of [
      config.authSecret,
      config.webClientSecret,
      config.introspectionSecret,
      config.rauthyAdminKey,
      config.verifierToken,
    ])
      expect(text).not.toContain(secret);
  });

  it("reports catalog disabled when no forge is mounted", async () => {
    const config = testConfig();
    const app = createApp({ db: {} as AppDatabase, config });
    const response = await app.request("/api/v1/auth/instance");
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      ok: true,
      data: {
        instanceId,
        services: {
          platformOrigin: testOrigin,
          gitOrigin,
          authOrigin: "https://auth.example.test",
        },
        oidcIssuerUrl: "https://auth.example.test/auth/v1/",
        registrationPolicy: "closed",
        catalog: { enabled: false },
      },
    });
  });
});

describe("forgejo disabled fallback", () => {
  it("requires an authenticated session before reporting FORGE_DISABLED", async () => {
    const config = testConfig();
    const app = createApp({ db: {} as AppDatabase, config });
    const unauthenticated = await app.request("/api/v1/forgejo/repos");
    expect(unauthenticated.status).toBe(401);
    expect(await unauthenticated.json()).toMatchObject({ error: { code: "AUTH_REQUIRED" } });

    const token = randomToken();
    const user = makeUser();
    const sessionRow = {
      id: makeSession("native_rust").id,
      userId: user.id,
      channel: "native_rust" as const,
      sessionEpoch: 0n,
      absoluteExpiresAt: new Date(Date.now() + 7200000),
      tokenDigest: createHash("sha256").update(token).digest("hex"),
      ipAddress: null,
      userAgent: null,
      expiresAt: new Date(Date.now() + 3600000),
      createdAt: new Date(),
      updatedAt: new Date(),
    };
    type FakeQuery = {
      from: (...args: unknown[]) => FakeQuery;
      innerJoin: (...args: unknown[]) => FakeQuery;
      where: (...args: unknown[]) => FakeQuery;
      limit: (...args: unknown[]) => unknown;
    };
    const selectChain: FakeQuery = {
      from: () => selectChain,
      innerJoin: () => selectChain,
      where: () => selectChain,
      limit: () => [{ user, session: sessionRow, needsRenew: false }],
    };
    const db = {
      select: () => selectChain,
    } as unknown as AppDatabase;
    const authenticated = createApp({ db, config });
    const response = await authenticated.request("/api/v1/forgejo/repos", {
      headers: {
        authorization: `Bearer ${token}`,
        "x-daydream-client": "native-rust/2",
      },
    });
    expect(response.status).toBe(503);
    expect(await response.json()).toMatchObject({ ok: false, error: { code: "FORGE_DISABLED" } });
    const nested = await authenticated.request("/api/v1/forgejo/repos/1/git-credentials", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "x-daydream-client": "native-rust/2",
        "content-type": "application/json",
      },
      body: "{}",
    });
    expect(nested.status).toBe(503);
    expect(await nested.json()).toMatchObject({ ok: false, error: { code: "FORGE_DISABLED" } });
  });
});

function makeForgeClient(extra: Partial<ForgeSettings> = {}) {
  return new ForgeClient({
    instanceId,
    gitOrigin,
    readToken: "R".repeat(32),
    adminToken: "A".repeat(32),
    publisherToken: "P".repeat(32),
    publisherId: "7",
    builderDigest: "builder",
    workflowDigest: "workflow",
    ...extra,
  });
}

type FetchCall = { url: URL; method: string; headers: Headers; body?: string };
function recordFetch() {
  vi.restoreAllMocks();
  const calls: FetchCall[] = [];
  const responders: Array<(call: FetchCall) => Response | Promise<Response>> = [];
  const mock = vi.spyOn(globalThis, "fetch");
  mock.mockImplementation(async (input, init) => {
    const call: FetchCall = {
      url: new URL(String(input)),
      method: init?.method ?? "GET",
      headers: new Headers(init?.headers),
      body: typeof init?.body === "string" ? init.body : undefined,
    };
    calls.push(call);
    const responder = responders.shift();
    if (!responder) throw new Error(`unexpected request ${call.method} ${call.url.pathname}`);
    return await responder(call);
  });
  return {
    calls,
    mock,
    respond: (fn: (call: FetchCall) => Response | Promise<Response>) => responders.push(fn),
  };
}

describe("forgejo client provisioning", () => {
  it("claims an external account only with an exact source login and safe attributes", async () => {
    const client = makeForgeClient({ oidcSourceId: 5 });
    const fetch = recordFetch();
    fetch.respond(() =>
      Response.json([
        { id: 9, login: "ext_user", login_name: "subject-ext", source_id: 5, is_admin: false },
        { id: 10, login: "admin_user", login_name: "subject-ext", source_id: 5, is_admin: true },
        { id: 7, login: "publisher", login_name: "subject-ext", source_id: 5, is_admin: false },
        { id: 3, login: "bound_user", login_name: "subject-ext", source_id: 5, is_admin: false },
        {
          id: 11,
          login: "daydream-packages",
          login_name: "subject-ext",
          source_id: 5,
          is_admin: false,
        },
        { id: 12, login: "other_source", login_name: "subject-ext", source_id: 6, is_admin: false },
        { id: 13, login: "near_match", login_name: "subject-ext ", source_id: 5, is_admin: false },
      ]),
    );
    const result = await client.ensurePrincipalUser({
      instanceId,
      userId,
      username: "member_alpha",
      displayName: "Member",
      oidcSubject: "subject-ext",
      boundForgeIds: new Set(["3"]),
      oidcSourceId: 5,
    });
    expect(result).toEqual({ id: "9", login: "ext_user" });
    expect(fetch.calls).toHaveLength(1);
    expect(fetch.calls[0]!.method).toBe("GET");
    expect(fetch.calls[0]!.url.pathname).toBe("/api/v1/admin/users");
    expect(fetch.calls[0]!.url.searchParams.get("source_id")).toBe("5");
    expect(fetch.calls[0]!.url.searchParams.get("login_name")).toBe("subject-ext");
    expect(fetch.calls[0]!.headers.get("authorization")).toBe(`token ${"A".repeat(32)}`);
  });

  it("creates an isolated local account with a safe login, email and high-entropy password", async () => {
    const client = makeForgeClient();
    const fetch = recordFetch();
    let createdLogin = "";
    fetch.respond((call) => {
      const body = JSON.parse(call.body ?? "{}") as Record<string, unknown>;
      createdLogin = String(body.username);
      return Response.json({ id: 21, login: createdLogin }, { status: 201 });
    });
    fetch.respond((call) => {
      expect(call.url.pathname).toBe(`/api/v1/users/${createdLogin}`);
      return Response.json({ id: 21, login: createdLogin, is_admin: false });
    });
    const result = await client.ensurePrincipalUser({
      instanceId,
      userId,
      username: "Admin",
      displayName: "Member",
      oidcSubject: "member-subject",
      boundForgeIds: new Set(),
    });
    expect(result).toEqual({ id: "21", login: createdLogin });
    expect(createdLogin).toMatch(/^[a-z0-9][a-z0-9_-]*$/);
    expect(createdLogin).not.toBe("admin");
    expect(createdLogin).not.toBe("daydream-packages");
    const post = fetch.calls.find((call) => call.method === "POST")!;
    const payload = JSON.parse(post.body!) as Record<string, unknown>;
    expect(payload).toMatchObject({
      username: createdLogin,
      email: `${createdLogin}@users.invalid`,
      full_name: "Member",
      must_change_password: false,
      send_notify: false,
    });
    expect(payload.password).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(JSON.stringify(payload)).not.toContain("subject-ext");
    expect(fetch.calls.map((call) => `${call.method} ${call.url.pathname}`)).toEqual([
      "POST /api/v1/admin/users",
      `GET /api/v1/users/${createdLogin}`,
    ]);
  });

  it("retries 422 collisions with a hash suffix and still verifies the readback", async () => {
    const client = makeForgeClient();
    const fetch = recordFetch();
    let accepted = "";
    fetch.respond(() => new Response(null, { status: 422 }));
    fetch.respond((call) => {
      const body = JSON.parse(call.body ?? "{}") as Record<string, unknown>;
      accepted = String(body.username);
      return Response.json({ id: 31, login: accepted }, { status: 201 });
    });
    fetch.respond((call) => {
      expect(call.url.pathname).toBe(`/api/v1/users/${accepted}`);
      return Response.json({ id: 31, login: accepted, is_admin: false });
    });
    const result = await client.ensurePrincipalUser({
      instanceId,
      userId,
      username: "member_alpha",
      displayName: "Member",
      oidcSubject: "member-subject",
      boundForgeIds: new Set(),
    });
    expect(result).toEqual({ id: "31", login: accepted });
    const posts = fetch.calls.filter((call) => call.method === "POST");
    expect(posts).toHaveLength(2);
    const first = JSON.parse(posts[0]!.body!) as Record<string, unknown>;
    const second = JSON.parse(posts[1]!.body!) as Record<string, unknown>;
    const suffix = createHash("sha256")
      .update(`${instanceId}:${userId}:1`)
      .digest("hex")
      .slice(0, 8);
    expect(second.username).not.toBe(first.username);
    expect(String(second.username)).toMatch(new RegExp(`_${suffix}$`));
    expect(second.email).toBe(`${second.username}@users.invalid`);
    expect(second.must_change_password).toBe(false);
    expect(second.send_notify).toBe(false);
  });

  it("caps collisions, rejects admin readbacks and maps upstream failures", async () => {
    const client = makeForgeClient();
    const fetch = recordFetch();
    for (let i = 0; i < 6; i++) fetch.respond(() => new Response(null, { status: 422 }));
    await expect(
      client.ensurePrincipalUser({
        instanceId,
        userId,
        username: "member_alpha",
        displayName: "Member",
        oidcSubject: "member-subject",
        boundForgeIds: new Set(),
      }),
    ).rejects.toMatchObject({ status: 503, code: "FORGE_UNAVAILABLE" });
    expect(fetch.calls.filter((call) => call.method === "POST")).toHaveLength(6);

    const readback = recordFetch();
    readback.respond(() => Response.json({ id: 41, login: "member_x" }, { status: 201 }));
    readback.respond(() => Response.json({ id: 41, login: "member_x", is_admin: true }));
    await expect(
      client.ensurePrincipalUser({
        instanceId,
        userId,
        username: "member_x",
        displayName: "Member",
        oidcSubject: "member-subject",
        boundForgeIds: new Set(),
      }),
    ).rejects.toMatchObject({ status: 403, code: "FORBIDDEN_ROLE" });

    const down = recordFetch();
    down.respond(() => new Response(null, { status: 502 }));
    await expect(
      client.ensurePrincipalUser({
        instanceId,
        userId,
        username: "member_x",
        displayName: "Member",
        oidcSubject: "member-subject",
        boundForgeIds: new Set(),
      }),
    ).rejects.toMatchObject({ status: 503, code: "FORGE_UNAVAILABLE" });

    const offline = recordFetch();
    offline.mock.mockRejectedValue(new TypeError("network unreachable"));
    await expect(
      client.ensurePrincipalUser({
        instanceId,
        userId,
        username: "member_x",
        displayName: "Member",
        oidcSubject: "member-subject",
        boundForgeIds: new Set(),
      }),
    ).rejects.toMatchObject({ status: 503, code: "FORGE_UNAVAILABLE" });
  });

  it("does not claim a matching external account when it is an administrator", async () => {
    const client = makeForgeClient({ oidcSourceId: 5 });
    const fetch = recordFetch();
    fetch.respond(() =>
      Response.json([
        { id: 51, login: "ext_admin", login_name: "subject-ext", source_id: 5, is_admin: true },
      ]),
    );
    fetch.respond(() => Response.json({ id: 52, login: "member_alpha" }, { status: 201 }));
    fetch.respond(() => Response.json({ id: 52, login: "member_alpha", is_admin: false }));
    const result = await client.ensurePrincipalUser({
      instanceId,
      userId,
      username: "member_alpha",
      displayName: "Member",
      oidcSubject: "subject-ext",
      boundForgeIds: new Set(),
      oidcSourceId: 5,
    });
    expect(result).toEqual({ id: "52", login: "member_alpha" });
    expect(fetch.calls[0]!.method).toBe("GET");
    expect(fetch.calls[1]!.method).toBe("POST");
  });

  it("returns repository defaultBranch and maps create conflicts and outages", async () => {
    const client = makeForgeClient();
    const repoFetch = recordFetch();
    repoFetch.respond(() =>
      Response.json({
        id: 42,
        name: "demo",
        owner: { id: 4, login: "member" },
        default_branch: "trunk",
      }),
    );
    expect(await client.repository("42")).toEqual({
      id: "42",
      owner: "member",
      name: "demo",
      ownerId: "4",
      defaultBranch: "trunk",
    });

    const principal: Principal = {
      instanceId,
      userId,
      epoch: "0",
      subject: "member-subject",
      actorId: "4",
      login: "member",
      sessionId: "",
    };
    const input: CreateMiniAppRepoRequest = {
      slug: "demo",
      description: "demo app",
      visibility: "private",
    };
    const conflict = recordFetch();
    conflict.respond(() => Response.json({ id: 4, login: "member" }));
    conflict.respond(() => new Response(null, { status: 409 }));
    await expect(client.create(principal, input)).rejects.toMatchObject({
      status: 409,
      code: "REPO_ALREADY_EXISTS",
      message: "同名仓库已存在",
    });
    const conflict422 = recordFetch();
    conflict422.respond(() => Response.json({ id: 4, login: "member" }));
    conflict422.respond(() => new Response(null, { status: 422 }));
    await expect(client.create(principal, input)).rejects.toMatchObject({
      status: 409,
      code: "REPO_ALREADY_EXISTS",
    });
    const outage = recordFetch();
    outage.respond(() => Response.json({ id: 4, login: "member" }));
    outage.respond(() => new Response(null, { status: 503 }));
    await expect(client.create(principal, input)).rejects.toMatchObject({
      status: 503,
      code: "FORGE_UNAVAILABLE",
      message: "代码托管服务暂不可用",
    });
  });
});

function chatHarness(
  channel: ActiveSession["channel"],
  options: { config?: Partial<AppConfig>; session?: Partial<ActiveSession> } = {},
) {
  const config = testConfig(options.config);
  const user = makeUser();
  const session: ActiveSession = {
    ...makeSession(channel),
    ...options.session,
  };
  let executes = 0;
  let dbExecutes = 0;
  const tx = {
    async execute() {
      if (executes === 0 && options.session?.id === "trusted") {
        executes++;
        return { rows: [{ id: "bound" }] };
      }
      executes++;
      if (executes === (options.session?.id === "trusted" ? 4 : 3))
        return {
          rows: [
            {
              instance: config.instanceId,
              epoch: "1",
              roster: "1",
              seq: "0",
              kt: "0",
              digest: "0".repeat(64),
            },
          ],
        };
      if (executes === (options.session?.id === "trusted" ? 5 : 4))
        return { rows: [{ admin: false }] };
      if (executes === 5) return { rows: [{ due: false }] };
      return { rows: [] };
    },
  };
  const db = {
    transaction: async (fn: (t: typeof tx) => Promise<unknown>) => fn(tx),
    execute: async () => {
      dbExecutes++;
      if (dbExecutes === 1)
        return {
          rows: [
            {
              instance: config.instanceId,
              epoch: "1",
              roster: "1",
              seq: "0",
              kt: "0",
              digest: "0".repeat(64),
            },
          ],
        };
      if (dbExecutes === 2) return { rows: [{ admin: false }] };
      if (dbExecutes === 3) return { rows: [{ due: false }] };
      return { rows: [] };
    },
  } as unknown as AppDatabase;
  const services = {
    instanceId: config.instanceId,
    quota: {
      registerChatReclaimProvider() {},
    } as unknown as StorageQuotaService<Tx>,
    registerChatRevocationHook() {},
    canLaunch: async () => null,
  } as unknown as ChatServices;
  const app = new OpenAPIHono<ApiEnv>();
  app.use("*", async (c, next) => {
    c.set("config", config);
    c.set("db", db);
    c.set("user", user);
    c.set("session", session);
    await next();
  });
  app.route("/api/v1/chat", mountChat(db, config, services));
  return {
    app,
    config,
    user,
    session,
    get executes() {
      return executes;
    },
  };
}

describe("encrypted public chat HTTP channels", () => {
  it("returns the secret-free history key tag and channel-specific CSRF data", async () => {
    const token = randomToken();
    const web = chatHarness("web_cookie");
    const webResponse = await web.app.request("/api/v1/chat/session", {
      headers: {
        cookie: `${sessionCookie}=${token}`,
        origin: web.config.appOrigin,
      },
    });
    expect(webResponse.status).toBe(200);
    const webText = await webResponse.text();
    expect(JSON.parse(webText)).toEqual({
      ok: true,
      data: {
        instanceId,
        userId,
        admin: false,
        historyKeyTag: mac(authSecret, `chat-history:${web.session.id}`),
        csrf: mac(authSecret, `csrf:${token}`),
      },
    });
    expect(webText).not.toContain(token);
    expect(webText).not.toContain(web.session.id);

    const native = chatHarness("native_rust");
    const nativeResponse = await native.app.request("/api/v1/chat/session", {
      headers: {
        authorization: `Bearer ${token}`,
        "x-daydream-client": "native-rust/2",
      },
    });
    expect(nativeResponse.status).toBe(200);
    const nativeText = await nativeResponse.text();
    expect(JSON.parse(nativeText)).toEqual({
      ok: true,
      data: {
        instanceId,
        userId,
        admin: false,
        historyKeyTag: mac(authSecret, `chat-history:${native.session.id}`),
        csrf: null,
      },
    });
    expect(nativeText).not.toContain(token);
    expect(nativeText).not.toContain(native.session.id);
  });

  it("rejects mixed credentials, cross-origin writes, query strings and browser contexts", async () => {
    const token = randomToken();
    const csrf = mac(authSecret, `csrf:${token}`);
    const web = chatHarness("web_cookie", { session: { id: "trusted" } });
    const webHeaders = {
      cookie: `${sessionCookie}=${token}`,
      origin: web.config.appOrigin,
    };
    const badWebGets: Array<{ path: string; headers: Record<string, string> }> = [
      {
        path: "/api/v1/chat/session",
        headers: { ...webHeaders, authorization: "Bearer token" },
      },
      {
        path: "/api/v1/chat/session",
        headers: { ...webHeaders, origin: "https://other.example.test" },
      },
      { path: "/api/v1/chat/session?extra=1", headers: webHeaders },
      {
        path: "/api/v1/chat/session",
        headers: { ...webHeaders, "x-daydream-caller-scope": "scope" },
      },
      {
        path: "/api/v1/chat/session",
        headers: { ...webHeaders, "x-daydream-sandbox-gen": "1" },
      },
    ];
    for (const item of badWebGets) {
      expect((await web.app.request(item.path, { headers: item.headers })).status).toBe(403);
    }
    const singleOrigin = chatHarness("web_cookie", { config: { singleOriginNative: true } });
    expect(
      (
        await singleOrigin.app.request("/api/v1/chat/session", {
          headers: webHeaders,
        })
      ).status,
    ).toBe(403);

    const native = chatHarness("native_rust", { session: { id: "trusted" } });
    const nativeHeaders = {
      authorization: `Bearer ${token}`,
      "x-daydream-client": "native-rust/2",
    };
    const badNativeGets: Record<string, string>[] = [
      { ...nativeHeaders, cookie: `${sessionCookie}=${token}` },
      { ...nativeHeaders, origin: testOrigin },
      { ...nativeHeaders, referer: `${testOrigin}/` },
      { ...nativeHeaders, "sec-fetch-site": "same-origin" },
      { ...nativeHeaders, "sec-fetch-mode": "websocket" },
      { authorization: `Bearer ${token}` },
      { ...nativeHeaders, "x-daydream-client": "native-rust/1" },
    ];
    for (const headers of badNativeGets) {
      expect(
        (
          await native.app.request("/api/v1/chat/session", {
            headers,
          })
        ).status,
      ).toBe(403);
    }

    const post = (app: OpenAPIHono<ApiEnv>, headers: Record<string, string>, method = "POST") =>
      app.request("/api/v1/chat/messages", {
        method,
        headers: { ...headers, "content-type": "application/json" },
        body: method === "POST" ? "{}" : undefined,
      });
    expect((await post(web.app, { ...webHeaders, "X-Daydream-CSRF": csrf })).status).toBe(400);
    const badWebWrites: Record<string, string>[] = [
      { ...webHeaders, "X-Daydream-CSRF": mac(authSecret, `csrf:${token}wrong`) },
      { ...webHeaders },
      { cookie: webHeaders.cookie, "X-Daydream-CSRF": csrf },
      { ...webHeaders, "X-Daydream-CSRF": csrf, origin: "https://other.example.test" },
    ];
    for (const headers of badWebWrites) expect((await post(web.app, headers)).status).toBe(403);
    expect((await post(web.app, { ...webHeaders, "X-Daydream-CSRF": csrf }, "PUT")).status).toBe(
      403,
    );

    expect((await post(native.app, nativeHeaders)).status).toBe(400);
    const badNativeWrites: Record<string, string>[] = [
      { ...nativeHeaders, cookie: `${sessionCookie}=${token}` },
      { ...nativeHeaders, origin: testOrigin },
      { ...nativeHeaders, referer: `${testOrigin}/` },
      { ...nativeHeaders, "sec-fetch-site": "cross-site" },
    ];
    for (const headers of badNativeWrites)
      expect((await post(native.app, headers)).status).toBe(403);
    expect((await post(native.app, nativeHeaders, "PUT")).status).toBe(403);
    expect((await post(native.app, { authorization: nativeHeaders.authorization })).status).toBe(
      403,
    );
  });
});

describe("encrypted public chat websocket channels", () => {
  const boundDevice = randomUUID();
  const baseServices = {
    instanceId,
    quota: {} as StorageQuotaService<Tx>,
    registerChatRevocationHook() {},
    canLaunch: async () => null,
  } as unknown as ChatServices;

  async function startWs(
    options: {
      config?: Partial<AppConfig>;
      db?: unknown;
      sessionStatus?: number | ((call: number) => number);
      session?: { instanceId: string; userId: string; admin: boolean };
      wsOptions?: Parameters<typeof attachChat>[5];
    } = {},
  ) {
    const config = testConfig(options.config);
    const headersSeen: Headers[] = [];
    let authCalls = 0;
    const fakeApp = {
      async request(_path: string, init?: RequestInit) {
        if (_path === "/api/v1/chat/trust/bound")
          return Response.json({ ok: true, data: { deviceId: boundDevice } });
        const h = new Headers(init?.headers);
        headersSeen.push(h);
        authCalls++;
        const status =
          typeof options.sessionStatus === "function"
            ? options.sessionStatus(authCalls)
            : (options.sessionStatus ?? 200);
        if (status !== 200) return new Response(null, { status });
        return Response.json({
          ok: true,
          data: options.session ?? { instanceId, userId, admin: false },
        });
      },
    };
    const db =
      options.db ??
      ({
        execute: async () => ({ rows: [] }),
        transaction: async (fn: (tx: unknown) => Promise<unknown>) =>
          fn({ execute: async () => ({ rows: [] }) }),
      } as unknown);
    const server: Server = createServer();
    const stop = attachChat(
      server,
      fakeApp as unknown as ReturnType<typeof createApp>,
      db as AppDatabase,
      config,
      baseServices,
      options.wsOptions,
    );
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = (server.address() as AddressInfo).port;
    return {
      config,
      headersSeen,
      stop,
      url: (path = "/api/v1/chat/ws") => `ws://127.0.0.1:${port}${path}`,
      close: async () => {
        stop();
        await new Promise<void>((resolve) => server.close(() => resolve()));
      },
    };
  }

  function track(ws: WebSocket) {
    const messages: Array<Record<string, unknown>> = [];
    ws.on("message", (data) => {
      messages.push(JSON.parse(data.toString()) as Record<string, unknown>);
    });
    const closed = new Promise<{ code: number; reason: string }>((resolve) => {
      ws.once("close", (code, reason) => resolve({ code, reason: reason.toString() }));
    });
    return { messages, closed };
  }

  async function expectRejected(
    url: string,
    headers: Record<string, string>,
    protocols?: string[],
  ) {
    const ws = protocols
      ? new WebSocket(url, protocols, { headers })
      : new WebSocket(url, { headers });
    const outcome = await new Promise<string>((resolve) => {
      const timer = setTimeout(() => resolve("timeout"), 1500);
      ws.once("open", () => {
        clearTimeout(timer);
        resolve("open");
      });
      ws.once("error", () => {
        clearTimeout(timer);
        resolve("rejected");
      });
      ws.once("close", () => {
        clearTimeout(timer);
        resolve("rejected");
      });
    });
    if (ws.readyState !== WebSocket.CLOSED) ws.terminate();
    return outcome;
  }

  async function waitForOpen(ws: WebSocket) {
    await new Promise<void>((resolve, reject) => {
      ws.once("open", () => resolve());
      ws.once("error", reject);
      ws.once("unexpected-response", (_req, res) => reject(new Error(`status ${res.statusCode}`)));
    });
    await new Promise((resolve) => setTimeout(resolve, 30));
  }

  it("rejects bad paths, queries, protocols and mixed/browser upgrade contexts", async () => {
    vi.spyOn(pg.Client.prototype, "connect").mockRejectedValue(new Error("offline"));
    vi.spyOn(pg.Client.prototype, "end").mockResolvedValue(undefined);
    const server = await startWs();
    try {
      const webHeaders = {
        cookie: `${sessionCookie}=${randomToken()}`,
        origin: server.config.appOrigin,
      };
      const nativeHeaders = {
        authorization: `Bearer ${randomToken()}`,
        "x-daydream-client": "native-rust/2",
      };
      const rejected: Array<{
        path: string;
        headers: Record<string, string>;
        protocols?: string[];
      }> = [
        { path: "/api/v1/chat/other", headers: webHeaders },
        { path: "/api/v1/chat/ws?x=1", headers: webHeaders },
        { path: "/api/v1/chat/ws?lastEventSeq=123456789012345678901", headers: webHeaders },
        { path: "/api/v1/chat/ws", headers: webHeaders, protocols: ["proto"] },
        { path: "/api/v1/chat/ws", headers: { cookie: webHeaders.cookie } },
        {
          path: "/api/v1/chat/ws",
          headers: { ...webHeaders, origin: "https://other.example.test" },
        },
        { path: "/api/v1/chat/ws", headers: { ...nativeHeaders, cookie: webHeaders.cookie } },
        {
          path: "/api/v1/chat/ws",
          headers: { ...nativeHeaders, origin: server.config.appOrigin },
        },
        {
          path: "/api/v1/chat/ws",
          headers: { ...nativeHeaders, referer: `${server.config.appOrigin}/` },
        },
        {
          path: "/api/v1/chat/ws",
          headers: { ...nativeHeaders, "sec-fetch-site": "same-origin" },
        },
        { path: "/api/v1/chat/ws", headers: { authorization: nativeHeaders.authorization } },
        { path: "/api/v1/chat/ws", headers: { "x-daydream-client": "native-rust/2" } },
        {
          path: "/api/v1/chat/ws",
          headers: { ...nativeHeaders, "x-daydream-client": "native-rust/1" },
        },
        { path: "/api/v1/chat/ws", headers: {} },
      ];
      for (const item of rejected) {
        expect(await expectRejected(server.url(item.path), item.headers, item.protocols)).toBe(
          "rejected",
        );
      }
    } finally {
      await server.close();
    }
    const single = await startWs({ config: { singleOriginNative: true } });
    try {
      expect(
        await expectRejected(single.url(), {
          cookie: `${sessionCookie}=${randomToken()}`,
          origin: single.config.appOrigin,
        }),
      ).toBe("rejected");
    } finally {
      await single.close();
    }
  });

  it("preserves trusted proxy headers and sends close 4401 for platform session loss", async () => {
    vi.spyOn(pg.Client.prototype, "connect").mockRejectedValue(new Error("offline"));
    vi.spyOn(pg.Client.prototype, "end").mockResolvedValue(undefined);
    const server = await startWs();
    try {
      const ws = new WebSocket(server.url("/api/v1/chat/ws?lastEventSeq=4"), {
        headers: {
          authorization: `Bearer ${randomToken()}`,
          "x-daydream-client": "native-rust/2",
          "x-internal-proxy-secret": "proxy-secret",
          "x-forwarded-for": "203.0.113.10",
          "x-forwarded-proto": "https",
          "x-real-ip": "203.0.113.10",
        },
      });
      const seen = track(ws);
      await waitForOpen(ws);
      const forwarded = server.headersSeen[0]!;
      expect(forwarded.get("x-internal-proxy-secret")).toBe("proxy-secret");
      expect(forwarded.get("x-forwarded-for")).toBe("203.0.113.10");
      expect(forwarded.get("x-forwarded-proto")).toBe("https");
      expect(forwarded.get("x-real-ip")).toBe("203.0.113.10");
      expect(forwarded.get("host")).toBeTruthy();
      expect(forwarded.get("authorization")).toMatch(/^Bearer /);
      expect(forwarded.get("x-daydream-client")).toBe("native-rust/2");
      for (const removed of [
        "connection",
        "upgrade",
        "content-length",
        "transfer-encoding",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-protocol",
      ])
        expect(forwarded.has(removed)).toBe(false);
      server.stop.disconnect(instanceId, userId);
      const closed = await seen.closed;
      expect(closed.code).toBe(4401);
      expect(seen.messages).toContainEqual({
        type: "control_error",
        code: "UNAUTHORIZED",
        message: "UNAUTHORIZED",
      });
    } finally {
      await server.close();
    }
  });

  it("distinguishes device revocation and cursor expiry with close 1008", async () => {
    vi.spyOn(pg.Client.prototype, "connect").mockRejectedValue(new Error("offline"));
    vi.spyOn(pg.Client.prototype, "end").mockResolvedValue(undefined);
    let deviceChecks = 0;
    const deviceDb = {
      async execute() {
        deviceChecks++;
        if (deviceChecks === 1) return { rows: [{ active: true }] };
        return { rows: [] };
      },
      async transaction<T>(fn: (tx: unknown) => Promise<T>): Promise<T> {
        return fn({ execute: async () => ({ rows: [] }) });
      },
    };
    const deviceServer = await startWs({ db: deviceDb });
    try {
      const ws = new WebSocket(deviceServer.url(), {
        headers: {
          cookie: `${sessionCookie}=${randomToken()}`,
          origin: deviceServer.config.appOrigin,
        },
      });
      const seen = track(ws);
      await waitForOpen(ws);
      ws.send(JSON.stringify({ type: "subscribe", deviceId: boundDevice, after: "0" }));
      const closed = await seen.closed;
      expect(closed.code).toBe(1008);
      expect(seen.messages).toContainEqual({
        type: "control_error",
        code: "UNAUTHORIZED",
        message: "DEVICE_REVOKED",
      });
      expect(deviceChecks).toBe(2);
    } finally {
      await deviceServer.close();
    }

    let calls = 0;
    let stateCalls = 0;
    const cursorDb: {
      execute: () => Promise<{ rows: unknown[] }>;
      transaction: <T>(fn: (tx: unknown) => Promise<T>) => Promise<T>;
    } = {
      async execute() {
        calls++;
        if (calls === 1) return { rows: [{ active: true }] };
        if (calls === 2) return { rows: [{ ok: 1 }] };
        stateCalls++;
        return {
          rows: [
            {
              instance: instanceId,
              epoch: "1",
              roster: "1",
              seq: "2000",
              kt: "0",
              digest: "0".repeat(64),
            },
          ],
        };
      },
      async transaction<T>(fn: (tx: unknown) => Promise<T>): Promise<T> {
        return fn(cursorDb);
      },
    };
    const cursorServer = await startWs({ db: cursorDb });
    try {
      const ws = new WebSocket(cursorServer.url(), {
        headers: {
          authorization: `Bearer ${randomToken()}`,
          "x-daydream-client": "native-rust/2",
        },
      });
      const seen = track(ws);
      await waitForOpen(ws);
      ws.send(JSON.stringify({ type: "subscribe", deviceId: boundDevice, after: "0" }));
      const closed = await seen.closed;
      expect(closed.code).toBe(1008);
      expect(seen.messages).toContainEqual({
        type: "control_error",
        code: "CURSOR_EXPIRED_RECALIBRATE",
        message: "CURSOR_EXPIRED_RECALIBRATE",
      });
      expect(stateCalls).toBeGreaterThan(0);
    } finally {
      await cursorServer.close();
    }
  });

  it("closes inactive users as platform failures instead of device revocation", async () => {
    vi.spyOn(pg.Client.prototype, "connect").mockRejectedValue(new Error("offline"));
    vi.spyOn(pg.Client.prototype, "end").mockResolvedValue(undefined);
    let checks = 0;
    const db = {
      async execute() {
        checks++;
        return { rows: [{ active: false }] };
      },
      async transaction<T>(fn: (tx: unknown) => Promise<T>): Promise<T> {
        return fn({ execute: async () => ({ rows: [] }) });
      },
    };
    const server = await startWs({ db });
    try {
      const ws = new WebSocket(server.url(), {
        headers: {
          authorization: `Bearer ${randomToken()}`,
          "x-daydream-client": "native-rust/2",
        },
      });
      const seen = track(ws);
      await waitForOpen(ws);
      ws.send(JSON.stringify({ type: "subscribe", deviceId: boundDevice, after: "0" }));
      const closed = await seen.closed;
      expect(closed.code).toBe(4401);
      expect(seen.messages).toContainEqual({
        type: "control_error",
        code: "UNAUTHORIZED",
        message: "UNAUTHORIZED",
      });
      expect(checks).toBe(1);
    } finally {
      await server.close();
    }
  });

  it("closes expired sessions via read-only liveness check with 4401 without synthetic HTTP renewal", async () => {
    vi.spyOn(pg.Client.prototype, "connect").mockRejectedValue(new Error("offline"));
    vi.spyOn(pg.Client.prototype, "end").mockResolvedValue(undefined);
    let step = 0;
    const expiryDb = {
      async execute() {
        step++;
        if (step === 1) return { rows: [{ active: true }] };
        if (step === 2) return { rows: [{ ok: 1 }] };
        if (step === 3) return { rows: [] };
        // Periodic read-only liveness check reports expired/revoked session.
        return { rows: [{ userActive: true, sessionLive: false, deviceLive: true }] };
      },
      async transaction<T>(fn: (tx: unknown) => Promise<T>): Promise<T> {
        let inner = 0;
        return fn({
          async execute() {
            inner++;
            if (inner === 1)
              return {
                rows: [
                  {
                    instance: instanceId,
                    epoch: "1",
                    roster: "1",
                    seq: "0",
                    kt: "0",
                    digest: "0".repeat(64),
                  },
                ],
              };
            if (inner === 2) return { rows: [] };
            return { rows: [{ n: 128 }] };
          },
        });
      },
    };
    const server = await startWs({
      db: expiryDb,
      wsOptions: { livenessIntervalMs: 40, fallbackPollMs: 5000 },
    });
    try {
      const ws = new WebSocket(server.url(), {
        headers: {
          authorization: `Bearer ${randomToken()}`,
          "x-daydream-client": "native-rust/2",
        },
      });
      const seen = track(ws);
      await waitForOpen(ws);
      ws.send(JSON.stringify({ type: "subscribe", deviceId: boundDevice, after: "0" }));
      const closed = await seen.closed;
      expect(closed.code).toBe(4401);
      expect(seen.messages).toContainEqual({
        type: "control_error",
        code: "UNAUTHORIZED",
        message: "UNAUTHORIZED",
      });
      // Initial upgrade called /api/v1/chat/session once; liveness check never re-invoked synthetic HTTP.
      expect(server.headersSeen).toHaveLength(1);
    } finally {
      await server.close();
    }
  });
});

describe("forgejo repository routes", () => {
  function forgeApp(options: {
    db: AppDatabase;
    client: {
      config: ForgeSettings;
      ensurePrincipalUser?: (input: unknown) => Promise<{ id: string; login: string }>;
      create?: (p: unknown, input: CreateMiniAppRepoRequest) => Promise<CreateMiniAppRepoResponse>;
      repository?: (id: string) => Promise<unknown>;
      can?: (p: unknown, repo: unknown, write: boolean) => Promise<boolean>;
    };
    session?: Partial<ActiveSession>;
  }) {
    const config = testConfig();
    const user = makeUser();
    const session: ActiveSession = { ...makeSession("native_rust"), ...options.session };
    const allocate = async () => "33333333-3333-4333-8333-333333333333";
    const app = new OpenAPIHono<ApiEnv>();
    app.onError((error, c) => {
      if (error instanceof AppException)
        return fail(c, error.code, error.message, error.details, error.status);
      return c.json({ ok: false, error: { code: "INTERNAL_ERROR", message: "error" } }, 500);
    });
    app.use("*", async (c, next) => {
      c.set("config", config);
      c.set("db", options.db);
      c.set("user", user);
      c.set("session", session);
      await next();
    });
    app.route(
      "/api/v1",
      forgeRoutes(options.db, options.client as unknown as ForgeClient, allocate),
    );
    return { app, config, user, session };
  }

  it("commits the principal mapping before creating a repository so failures cannot orphan it", async () => {
    const principals = new Map<string, { login: string; forgeId: string }>();
    const events: string[] = [];
    let ensured: { id: string; login: string } | undefined;
    let ensues = 0;
    let txn = 0;
    const db = {
      async transaction<T>(fn: (tx: unknown) => Promise<T>): Promise<T> {
        const id = ++txn;
        let step = 0;
        const pending = new Map(principals);
        const tx = {
          async execute() {
            step++;
            if (id === 1) {
              if (step === 1) {
                events.push("advisory_lock");
                return { rows: [] };
              }
              if (step === 2) {
                events.push("live_check");
                return { rows: [{ id: userId }] };
              }
              if (step === 3) {
                events.push("recheck_principal");
                const current = principals.get(userId);
                return { rows: current ? [{ login: current.login }] : [] };
              }
              if (step === 4) {
                events.push("bound_ids");
                return { rows: [...principals.values()].map((value) => ({ id: value.forgeId })) };
              }
              if (step === 5) {
                events.push("insert_principal");
                pending.set(userId, { login: ensured!.login, forgeId: ensured!.id });
                return { rows: [] };
              }
            }
            if (id === 2) {
              if (step === 1) {
                events.push("principal_check");
                const current = principals.get(userId);
                return {
                  rows: current
                    ? [
                        {
                          instanceId,
                          userId,
                          subject: "member-subject",
                          epoch: "0",
                          actorId: current.forgeId,
                          login: current.login,
                          sessionId: makeSession("native_rust").id,
                        },
                      ]
                    : [],
                };
              }
              if (step === 2) {
                events.push("check_slug");
                return { rows: [] };
              }
              if (step === 3) {
                events.push("insert_repository");
                return { rows: [] };
              }
            }
            throw new Error(`unexpected execute ${id}:${step}`);
          },
        };
        const result = await fn(tx);
        principals.clear();
        for (const [k, v] of pending) principals.set(k, v);
        events.push(`commit_${id}`);
        return result;
      },
    } as unknown as AppDatabase;

    const failing = forgeApp({
      db,
      client: {
        config: { ...makeForgeClient().config, oidcSourceId: 5 },
        async ensurePrincipalUser(input) {
          ensues++;
          events.push("ensure_user");
          expect(input).toMatchObject({
            instanceId,
            userId,
            username: "member_alpha",
            displayName: "Member",
            oidcSubject: "member-subject",
            oidcSourceId: 5,
          });
          expect((input as { boundForgeIds: Set<string> }).boundForgeIds).toBeInstanceOf(Set);
          ensured = { id: "100", login: "member_ab12cd34" };
          return ensured;
        },
        async create() {
          events.push("create_repo");
          throw new Error("upstream failure");
        },
      },
    });
    const failed = await failing.app.request("/api/v1/forgejo/repos", {
      method: "POST",
      headers: { "content-type": "application/json", "x-daydream-client": "native-rust/2" },
      body: JSON.stringify({ slug: "demo-app" }),
    });
    expect(failed.status).toBe(500);
    expect(ensues).toBe(1);
    expect(principals.get(userId)).toEqual({ login: "member_ab12cd34", forgeId: "100" });
    expect(events.indexOf("live_check")).toBeGreaterThan(events.indexOf("advisory_lock"));
    expect(events.indexOf("live_check")).toBeLessThan(events.indexOf("ensure_user"));
    expect(events.indexOf("commit_1")).toBeGreaterThan(events.indexOf("insert_principal"));
    expect(events.indexOf("check_slug")).toBeGreaterThan(events.indexOf("commit_1"));
    expect(events.indexOf("create_repo")).toBeGreaterThan(events.indexOf("check_slug"));
    expect(events).not.toContain("insert_repository");

    const success = forgeApp({
      db: (() => {
        let innerTxn = 0;
        return {
          async transaction<T>(fn: (tx: unknown) => Promise<T>): Promise<T> {
            const id = ++innerTxn;
            let step = 0;
            return fn({
              async execute() {
                step++;
                if (id === 1) {
                  if (step === 1) return { rows: [] };
                  if (step === 2) return { rows: [{ id: userId }] };
                  if (step === 3) {
                    const current = principals.get(userId);
                    return { rows: current ? [{ login: current.login }] : [] };
                  }
                  if (step === 4) return { rows: [{ id: "100" }] };
                }
                if (id === 2) {
                  if (step === 1) {
                    const current = principals.get(userId)!;
                    return {
                      rows: [
                        {
                          instanceId,
                          userId,
                          subject: "member-subject",
                          epoch: "0",
                          actorId: current.forgeId,
                          login: current.login,
                          sessionId: makeSession("native_rust").id,
                        },
                      ],
                    };
                  }
                  if (step === 2 || step === 3) return { rows: [] };
                }
                throw new Error("unexpected");
              },
            });
          },
        } as unknown as AppDatabase;
      })(),
      client: {
        config: { ...makeForgeClient().config, oidcSourceId: 5 },
        async ensurePrincipalUser() {
          throw new Error("existing mapping must not provision again");
        },
        async create() {
          return {
            immutableRepoId: "42",
            owner: "member_ab12cd34",
            repoName: "demo-app",
            cloneUrlHttps: `${gitOrigin}/member_ab12cd34/demo-app.git`,
            defaultBranch: "main",
          };
        },
      },
    });
    const created = await success.app.request("/api/v1/forgejo/repos", {
      method: "POST",
      headers: { "content-type": "application/json", "x-daydream-client": "native-rust/2" },
      body: JSON.stringify({ slug: "demo-app" }),
    });
    expect(created.status).toBe(201);
    expect(await created.json()).toMatchObject({
      ok: true,
      data: {
        immutableRepoId: "42",
        owner: "member_ab12cd34",
        repoName: "demo-app",
        cloneUrlHttps: `${gitOrigin}/member_ab12cd34/demo-app.git`,
        defaultBranch: "main",
      },
    });
  });

  it("lists repositories read-only, filters permissions and never provisions without a mapping", async () => {
    let noMappingCalls = 0;
    const noMappingDb = {
      get calls() {
        return noMappingCalls;
      },
      async execute() {
        noMappingCalls++;
        return {
          rows: [
            {
              instanceId,
              userId,
              subject: "member-subject",
              epoch: "0",
              actorId: null,
              login: null,
              sessionId: "",
            },
          ],
        };
      },
    } as unknown as AppDatabase & { calls: number };
    const repositorySpy = vi.fn(async (id: string) => {
      throw new Error(`unexpected repository ${id}`);
    });
    const noMapping = forgeApp({
      db: noMappingDb,
      client: {
        config: makeForgeClient().config,
        repository: repositorySpy,
        can: async () => true,
        async ensurePrincipalUser() {
          throw new Error("read-only route must not provision");
        },
      },
    });
    const empty = await noMapping.app.request("/api/v1/forgejo/repos");
    expect(empty.status).toBe(200);
    expect(await empty.json()).toEqual({ ok: true, data: [] });
    expect(repositorySpy).not.toHaveBeenCalled();
    expect(noMappingDb.calls).toBe(1);

    const principal: Principal = {
      instanceId,
      userId,
      epoch: "0",
      subject: "member-subject",
      actorId: "100",
      login: "member_ab12cd34",
      sessionId: "",
    };
    const repoRows = [
      { immutableRepoId: "42", slug: "demo-app" },
      { immutableRepoId: "43", slug: "hidden-app" },
      { immutableRepoId: "44", slug: "package-app" },
      { immutableRepoId: "45", slug: "deleted-app" },
    ];
    const listedDb = () => {
      let calls = 0;
      return {
        async execute() {
          calls++;
          if (calls === 1) return { rows: [principal] };
          if (calls === 2) return { rows: repoRows };
          return { rows: [] };
        },
      } as unknown as AppDatabase;
    };
    const checked: string[] = [];
    const listed = forgeApp({
      db: listedDb(),
      client: {
        config: makeForgeClient().config,
        async repository(id) {
          if (id === "45") throw new AppException("FORBIDDEN_ROLE", "revoked");
          if (id === "44")
            return {
              id: "44",
              owner: "daydream-packages",
              name: "package-app",
              ownerId: "7",
              defaultBranch: "main",
            };
          return {
            id,
            owner: "member_ab12cd34",
            name: id === "42" ? "demo-app" : "hidden-app",
            ownerId: "100",
            defaultBranch: id === "42" ? "trunk" : "main",
          };
        },
        async can(_p, repo) {
          const r = repo as { id: string };
          checked.push(r.id);
          return r.id === "42";
        },
      },
    });
    const response = await listed.app.request("/api/v1/forgejo/repos");
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ok: true,
      data: [
        {
          immutableRepoId: "42",
          slug: "demo-app",
          owner: "member_ab12cd34",
          repoName: "demo-app",
          cloneUrlHttps: `${gitOrigin}/member_ab12cd34/demo-app.git`,
          defaultBranch: "trunk",
        },
      ],
    });
    expect(checked).toContain("42");
    expect(checked).toContain("43");
    expect(checked).not.toContain("44");
    expect(checked).not.toContain("45");

    const expiredDb = { execute: vi.fn() } as unknown as AppDatabase;
    const expired = forgeApp({
      db: expiredDb,
      client: { config: makeForgeClient().config },
      session: { expiresAt: new Date(Date.now() - 1000) },
    });
    const denied = await expired.app.request("/api/v1/forgejo/repos");
    expect(denied.status).toBe(403);

    const unavailable = forgeApp({
      db: listedDb(),
      client: {
        config: makeForgeClient().config,
        async repository() {
          throw new AppException(
            "FORGE_UNAVAILABLE" as ErrorCode,
            "代码托管服务暂不可用",
            undefined,
            503,
          );
        },
        can: async () => true,
      },
    });
    const outage = await unavailable.app.request("/api/v1/forgejo/repos");
    expect(outage.status).toBe(503);
    expect(await outage.json()).toMatchObject({ ok: false, error: { code: "FORGE_UNAVAILABLE" } });
  });

  it("rejects browser or non-native principals before provisioning", async () => {
    let transactions = 0;
    let executes = 0;
    const db = {
      async transaction<T>(fn: (tx: unknown) => Promise<T>): Promise<T> {
        transactions++;
        return fn({
          async execute() {
            executes++;
            return { rows: [] };
          },
        });
      },
    } as unknown as AppDatabase;
    const ensurePrincipalUser = vi.fn(async () => ({ id: "100", login: "member_ab12cd34" }));
    const client = {
      config: makeForgeClient().config,
      ensurePrincipalUser,
    };
    const nativeHeaders = {
      "content-type": "application/json",
      "x-daydream-client": "native-rust/2",
    };
    const cases: Array<{
      session?: Partial<ActiveSession>;
      headers: Record<string, string>;
    }> = [
      {
        session: { channel: "web_cookie" },
        headers: {
          ...nativeHeaders,
          cookie: `${sessionCookie}=${randomToken()}`,
          origin: testOrigin,
        },
      },
      {
        session: { channel: "web_cookie" },
        headers: nativeHeaders,
      },
      {
        headers: { "content-type": "application/json", authorization: `Bearer ${randomToken()}` },
      },
    ];
    for (const item of cases) {
      const app = forgeApp({
        db,
        client,
        ...(item.session ? { session: item.session } : {}),
      });
      const response = await app.app.request("/api/v1/forgejo/repos", {
        method: "POST",
        headers: item.headers,
        body: JSON.stringify({ slug: "demo-app" }),
      });
      expect(response.status).toBe(403);
      expect(await response.json()).toMatchObject({ ok: false, error: { code: "FORBIDDEN_ROLE" } });
    }
    expect(transactions).toBe(0);
    expect(executes).toBe(0);
    expect(ensurePrincipalUser).not.toHaveBeenCalled();
  });

  it("rejects inactive users or stale sessions for provisioning and listing", async () => {
    let transactions = 0;
    let executes = 0;
    const writes: number[] = [];
    const db = {
      async transaction<T>(fn: (tx: unknown) => Promise<T>): Promise<T> {
        transactions++;
        let step = 0;
        return fn({
          async execute() {
            executes++;
            step++;
            if (step <= 2) return { rows: [] };
            writes.push(step);
            return { rows: [] };
          },
        });
      },
    } as unknown as AppDatabase;
    const ensurePrincipalUser = vi.fn(async () => ({ id: "100", login: "member_ab12cd34" }));
    const denied = forgeApp({
      db,
      client: { config: makeForgeClient().config, ensurePrincipalUser },
    });
    const post = await denied.app.request("/api/v1/forgejo/repos", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-daydream-client": "native-rust/2",
      },
      body: JSON.stringify({ slug: "demo-app" }),
    });
    expect(post.status).toBe(403);
    expect(await post.json()).toMatchObject({ ok: false, error: { code: "FORBIDDEN_ROLE" } });
    expect(transactions).toBe(1);
    expect(executes).toBe(2);
    expect(writes).toEqual([]);
    expect(ensurePrincipalUser).not.toHaveBeenCalled();

    const repository = vi.fn(async () => {
      throw new Error("listing must not call forge");
    });
    const listApp = forgeApp({
      db: { execute: async () => ({ rows: [] }) } as unknown as AppDatabase,
      client: { config: makeForgeClient().config, repository, can: async () => true },
    });
    const listed = await listApp.app.request("/api/v1/forgejo/repos");
    expect(listed.status).toBe(403);
    expect(await listed.json()).toMatchObject({ ok: false, error: { code: "FORBIDDEN_ROLE" } });
    expect(repository).not.toHaveBeenCalled();
  });
});
