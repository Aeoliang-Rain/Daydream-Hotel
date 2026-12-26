import { afterEach, describe, expect, it, vi } from "vitest";
import { createApp } from "../app.js";
import { assertValidConfig, loadConfig } from "../config.js";
import type { AppDatabase } from "../db/index.js";
import { internalServiceUrl } from "../lib/internal-url.js";
import { clearOidcCaches, discover, introspect } from "../modules/oidc/tokens.js";

const shared = "https://hotel.example.org";
const single = loadConfig({
  isProduction: true,
  platformOrigin: shared,
  appOrigin: shared,
  gitOrigin: shared,
  authOrigin: shared,
  oidcIssuerUrl: `${shared}/auth/v1/`,
  singleOriginNative: true,
  authInternalOrigin: "http://127.0.0.1:13001",
  gitInternalOrigin: "http://127.0.0.1:13002",
  instanceId: "be62a173-c47a-4cff-a05a-0e95999a63bf",
  webClientSecret: "C".repeat(64),
  introspectionSecret: "D".repeat(64),
  rauthyAdminKey: "E".repeat(64),
  verifierToken: "F".repeat(64),
  databaseUrl: "postgres://member:unique@localhost:5432/test",
  authSecret: "A".repeat(32),
  internalProxySecret: "B".repeat(32),
  bootstrapAdminUsername: "admin",
  enableApiDocs: false,
});
const legacy = loadConfig({
  isProduction: true,
  platformOrigin: "https://app.example.org",
  appOrigin: "https://app.example.org",
  gitOrigin: "https://git.example.org",
  authOrigin: "https://auth.example.org",
  oidcIssuerUrl: "https://auth.example.org/auth/v1/",
  instanceId: single.instanceId,
  webClientSecret: single.webClientSecret,
  introspectionSecret: single.introspectionSecret,
  rauthyAdminKey: single.rauthyAdminKey,
  verifierToken: single.verifierToken,
  databaseUrl: single.databaseUrl,
  authSecret: single.authSecret,
  internalProxySecret: single.internalProxySecret,
  bootstrapAdminUsername: "admin",
  enableApiDocs: false,
});

afterEach(() => {
  clearOidcCaches();
  vi.restoreAllMocks();
});

describe("service topology", () => {
  it("accepts the explicit single-origin native mode and keeps distinct origins as default", () => {
    expect(() => assertValidConfig(single, {})).not.toThrow();
    expect(() => assertValidConfig(legacy, {})).not.toThrow();
    expect(single.singleOriginNative).toBe(true);
    expect(legacy.singleOriginNative).toBe(false);
  });

  it("rejects mixed, incomplete or malformed single-origin configurations", () => {
    for (const patch of [
      { singleOriginNative: false },
      {
        authOrigin: "https://auth.example.org",
        oidcIssuerUrl: "https://auth.example.org/auth/v1/",
      },
      { gitOrigin: "https://git.example.org" },
      { oidcIssuerUrl: `${shared}/auth/v1` },
      { oidcIssuerUrl: `${shared}/other/v1/` },
      { authInternalOrigin: null },
      { gitInternalOrigin: null },
      { authInternalOrigin: "http://127.0.0.1:13001/path" },
      { gitInternalOrigin: "ftp://127.0.0.1:13002" },
    ])
      expect(() => assertValidConfig({ ...single, ...patch }, {})).toThrow();
    expect(() => assertValidConfig(single, { SINGLE_ORIGIN_NATIVE: "yes" })).toThrow();
    for (const patch of [
      { singleOriginNative: true },
      { singleOriginNative: true, authInternalOrigin: "http://127.0.0.1:13001" },
      {
        singleOriginNative: true,
        authInternalOrigin: "http://127.0.0.1:13001",
        gitInternalOrigin: "http://127.0.0.1:13002",
      },
    ])
      expect(() => assertValidConfig({ ...legacy, ...patch }, {})).toThrow();
  });

  it("maps public endpoints to internal backends without changing public URLs", () => {
    expect(
      internalServiceUrl(shared, "http://127.0.0.1:13001", `${shared}/auth/v1/oidc/introspect?x=1`),
    ).toBe("http://127.0.0.1:13001/auth/v1/oidc/introspect?x=1");
    expect(internalServiceUrl("https://auth.example.org", null, "https://x/y")).toBe("https://x/y");
    expect(() =>
      internalServiceUrl("https://auth.example.org", "http://127.0.0.1:13001", "https://x/y"),
    ).toThrow("INVALID_SERVICE_ENDPOINT");
    expect(() =>
      internalServiceUrl(shared, "http://127.0.0.1:13001", "https://other.example.org/auth/v1/"),
    ).toThrow();
  });

  it("discovers and introspects internally with the public issuer", async () => {
    const metadata = {
      issuer: single.oidcIssuerUrl,
      authorization_endpoint: `${shared}/auth/v1/oidc/authorize`,
      token_endpoint: `${shared}/auth/v1/oidc/token`,
      jwks_uri: `${shared}/auth/v1/.well-known/openid-configuration/jwks`,
      introspection_endpoint: `${shared}/auth/v1/oidc/introspect`,
      end_session_endpoint: `${shared}/auth/v1/oidc/logout`,
    };
    const stub = vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json(metadata));
    const meta = await discover(single);
    expect(stub.mock.calls[0]?.[0]).toBe(
      "http://127.0.0.1:13001/auth/v1/.well-known/openid-configuration",
    );
    expect(meta.issuer).toBe(single.oidcIssuerUrl);
    expect(meta.end_session_endpoint).toBe(`${shared}/auth/v1/oidc/logout`);
    stub.mockResolvedValueOnce(
      Response.json({
        active: true,
        client_id: "daydream-native",
        sub: "subject",
        iat: Math.floor(Date.now() / 1000),
      }),
    );
    await introspect(single, meta, "proof", "subject", null);
    expect(stub.mock.calls.at(-1)?.[0]).toBe("http://127.0.0.1:13001/auth/v1/oidc/introspect");
    for (const bad of [
      { ...metadata, end_session_endpoint: "http://127.0.0.1:13001/auth/v1/oidc/logout" },
      { ...metadata, jwks_uri: "https://other.example.org/auth/v1/jwks" },
      { ...metadata, token_endpoint: `${shared}/auth/v1/oidc/token?x=1` },
    ]) {
      clearOidcCaches();
      stub.mockResolvedValueOnce(Response.json(bad));
      await expect(discover(single)).rejects.toMatchObject({ code: "AUTH_REQUIRED" });
    }
  });

  it("disables web login and cookie sessions but keeps native session APIs", async () => {
    const config = loadConfig({
      platformOrigin: shared,
      appOrigin: shared,
      gitOrigin: shared,
      authOrigin: shared,
      oidcIssuerUrl: `${shared}/auth/v1/`,
      singleOriginNative: true,
      authInternalOrigin: "http://127.0.0.1:13001",
      gitInternalOrigin: "http://127.0.0.1:13002",
      instanceId: single.instanceId,
      internalProxySecret: null,
      authSecret: single.authSecret,
      bootstrapAdminUsername: "admin",
      enableApiDocs: false,
      isProduction: false,
      databaseUrl: "pglite://memory",
    });
    const app = createApp({ db: {} as AppDatabase, config });
    const instance = await app.request("/api/v1/auth/instance");
    expect(instance.status).toBe(200);
    expect(await instance.json()).toMatchObject({
      ok: true,
      data: {
        services: { platformOrigin: shared, gitOrigin: shared, authOrigin: shared },
        oidcIssuerUrl: `${shared}/auth/v1/`,
      },
    });
    const login = await app.request("/api/v1/auth/oidc/login");
    expect(login.status).toBe(403);
    expect(await login.json()).toMatchObject({ error: { code: "FORBIDDEN_ROLE" } });
    expect(login.headers.get("set-cookie")).toBeNull();
    const cookieLogout = await app.request("/api/v1/auth/logout", {
      method: "POST",
      headers: { cookie: "__Host-dh_session=token" },
    });
    expect(cookieLogout.status).toBe(401);
    expect(await cookieLogout.json()).toMatchObject({ error: { code: "AUTH_REQUIRED" } });
    const browserNative = await app.request("/api/v1/auth/native/session", { method: "POST" });
    expect(browserNative.status).toBe(403);
    expect(await browserNative.json()).toMatchObject({
      error: { code: "FORBIDDEN_BROWSER_CONTEXT" },
    });
    const native = await app.request("/api/v1/auth/native/session", {
      method: "POST",
      headers: { "X-Daydream-Client": "native-rust/2", "content-type": "application/json" },
      body: "{}",
    });
    expect(native.status).toBe(401);
    expect(await native.json()).toMatchObject({ error: { code: "AUTH_REQUIRED" } });
  });
});
