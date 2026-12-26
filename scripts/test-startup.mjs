import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { mkdirSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fixture } from "./plugin-fixtures.mjs";
import { publish } from "./plugin-publish.mjs";
import { listenProbe } from "./test-ports.mjs";
if (process.argv.includes("--require-positive") && !process.env.STARTUP_TEST_URL)
  throw Error("Missing STARTUP_TEST_URL");
const local = "127.0.0.1";
let hits = 0;
const trap = createServer((s) => {
  hits++;
  s.destroy();
});
await listenProbe(trap, 20);
const free = createServer();
const port = await listenProbe(free, 21);
await new Promise((resolve) => free.close(resolve));
const upload = mkdtempSync(join(tmpdir(), "dh-start-"));
const admin = "admin-subject";
const base = {
  NODE_ENV: "production",
  DATABASE_URL: `postgresql://member:fixture@127.0.0.1:${trap.address().port}/empty`,
  APP_ORIGIN: "https://suite.invalid",
  GIT_ORIGIN: "https://git.suite.invalid",
  AUTH_ORIGIN: "https://auth.suite.invalid",
  OIDC_ISSUER_URL: "https://auth.suite.invalid/auth/v1/",
  ALLOW_TEST_HOSTS: "true",
  INSTANCE_ID: "f56e8fcc-44d7-4e6b-8add-e45ec17ee83b",
  OIDC_WEB_CLIENT_SECRET: "A".repeat(64),
  OIDC_INTROSPECTION_SECRET: "B".repeat(64),
  RAUTHY_ADMIN_KEY: "C".repeat(64),
  RAUTHY_REVOCATION_VERIFIER_TOKEN: "D".repeat(64),
  AUTH_SECRET: "X".repeat(36),
  INTERNAL_PROXY_SECRET: "Y".repeat(36),
  API_HOST: local,
  API_PORT: String(port),
  UPLOAD_DIR: upload,
  BOOTSTRAP_ADMIN_OIDC_SUBJECT: admin,
  BOOTSTRAP_ADMIN_USERNAME: "admin",
  BOOTSTRAP_ADMIN_DISPLAY_NAME: "测试管理员",
};
function launch(entry, env) {
  return spawn(process.execPath, [`apps/api/dist/${entry}.js`], {
    env: { ...process.env, ...base, ...env },
    windowsHide: true,
    timeout: 60000,
  });
}
async function run(entry, env, ok = false) {
  const child = launch(entry, env);
  let output = "";
  for (const stream of [child.stdout, child.stderr])
    stream.on("data", (b) => {
      output += b;
    });
  const [code] = await once(child, "close");
  assert.equal(code, ok ? 0 : 1);
  for (const v of [
    base.AUTH_SECRET,
    base.INTERNAL_PROXY_SECRET,
    env.DATABASE_URL,
    admin,
    env.BOOTSTRAP_ADMIN_OIDC_SUBJECT,
    "Listening on",
  ])
    if (v) assert(!output.includes(v));
  return output;
}
try {
  const singleOrigins = {
    APP_ORIGIN: "https://suite.invalid",
    AUTH_ORIGIN: "https://suite.invalid",
    GIT_ORIGIN: "https://suite.invalid",
    OIDC_ISSUER_URL: "https://suite.invalid/auth/v1/",
  };
  const invalidPatches = [
    { GIT_ORIGIN: "https://suite.invalid:8443" },
    { OIDC_ISSUER_URL: "https://auth.suite.invalid/auth/v1" },
    { BOOTSTRAP_ADMIN_USERNAME: "" },
    { BOOTSTRAP_ADMIN_USERNAME: "", BOOTSTRAP_ADMIN_OIDC_SUBJECT: "" },
    { INSTANCE_TIMEZONE: "Bad/Zone" },
    { BOOTSTRAP_ADMIN_USERNAME: "?" },
    { DATABASE_URL: "pglite://memory" },
    { SINGLE_ORIGIN_NATIVE: "yes" },
    { SINGLE_ORIGIN_NATIVE: "true" },
    { SINGLE_ORIGIN_NATIVE: "true", ...singleOrigins },
    {
      SINGLE_ORIGIN_NATIVE: "true",
      ...singleOrigins,
      AUTH_INTERNAL_ORIGIN: "http://rauthy:8080",
      GIT_INTERNAL_ORIGIN: "http://forgejo:3000/path",
    },
  ];
  await Promise.all(
    ["index", "db/migrate", "db/seed"].map(async (entry) => {
      for (const patch of invalidPatches) await run(entry, patch);
    }),
  );
  await run("db/seed", {});
  assert.equal(hits, 0);
  const invalidCount = 3 * invalidPatches.length + 1;
  console.log(`${invalidCount} invalid startup cases, zero connections, no credentials logged`);
  if (process.env.STARTUP_TEST_URL) {
    const url = new URL(process.env.STARTUP_TEST_URL);
    assert.equal(url.hostname, local);
    assert.equal(url.pathname, "/startup");
    if (!url.password) url.password = "fixture";
    const fresh = { DATABASE_URL: url.href, BOOTSTRAP_ADMIN_OIDC_SUBJECT: "" };
    await run("db/migrate", fresh);
    await run("index", fresh);
    await run("db/migrate", { DATABASE_URL: url.href }, true);
    const bad = join(upload, "not-directory");
    writeFileSync(bad, "");
    assert.match(await run("index", { ...fresh, UPLOAD_DIR: bad }), /UPLOAD_DIR/);
    const seed = join(upload, "builtin");
    const root = join(upload, "external");
    const first = await fixture();
    const second = await fixture("second", "02");
    const expected = await publish({ root: seed, full: true, entries: [first] });
    mkdirSync(join(root, "releases"), { recursive: true });
    const api = launch("index", { ...fresh, BUILTIN_PLUGIN_DIR: seed, PLUGIN_DIR: root });
    let startupOutput = "";
    for (const stream of [api.stdout, api.stderr])
      stream?.on("data", (chunk) => {
        startupOutput = (startupOutput + chunk).slice(-4096);
      });
    try {
      const endpoint = `http://127.0.0.1:${port}/api/v1/health`;
      let res;
      for (let i = 0; i < 300 && !res; i++) {
        if (api.exitCode !== null || api.signalCode !== null) {
          throw Error(`API exited during startup (code=${api.exitCode}, signal=${api.signalCode})`);
        }
        await sleep(100);
        res = await fetch(endpoint, { signal: AbortSignal.timeout(1000) }).catch(() => undefined);
      }
      assert.equal(res?.status, 200, startupOutput ? "API failed health check" : undefined);
      assert.equal((await fetch(endpoint, { headers: { via: "proxy" } })).status, 403);
      assert.equal(
        (await fetch(endpoint, { headers: { "x-internal-proxy-secret": "bad" } })).status,
        403,
      );
      const urlFor = (p) => endpoint.replace("health", p);
      const headers = {
        "X-Internal-Proxy-Secret": base.INTERNAL_PROXY_SECRET,
        Origin: base.APP_ORIGIN,
        "Content-Type": "application/json",
      };
      const login = await fetch(urlFor("auth/login"), {
        headers,
        method: "POST",
        body: JSON.stringify({ username: base.BOOTSTRAP_ADMIN_USERNAME, password: admin }),
      });
      assert.equal(login.status, 401);
      const { Client } = await import("../apps/api/node_modules/pg/esm/index.mjs");
      const { randomBytes, createHash } = await import("node:crypto");
      const db = new Client({ connectionString: url.href });
      await db.connect();
      try {
        const token = randomBytes(32).toString("base64url");
        const inserted = await db.query(
          "INSERT INTO sessions(user_id,token_digest,channel,session_epoch,expires_at,absolute_expires_at) SELECT id,$1,'web_cookie',authz_revocation_epoch,now()+interval '7 days',now()+interval '30 days' FROM users WHERE oidc_subject=$2",
          [createHash("sha256").update(token).digest("hex"), admin],
        );
        assert.equal(inserted.rowCount, 1);
        headers.Cookie = `__Host-dh_session=${token}`;
      } finally {
        await db.end();
      }
      for (const route of ["/api/docs", "/api/openapi.json"])
        assert.equal(
          (await fetch(endpoint.replace("/api/v1/health", route), { headers })).status,
          404,
        );
      // The old registry remains available to local tools only, never over HTTP.
      const { PluginStore } = await import("../apps/api/dist/modules/plugins.js");
      const store = new PluginStore({ pluginDir: root, builtinPluginDir: seed });
      async function check(entries) {
        for (const route of ["plugins/registry", "plugins/sample/bundle", "catalog"])
          assert.equal((await fetch(urlFor(route), { headers })).status, 404);
        const { registry } = await store.current();
        assert.deepEqual(
          registry.plugins.map((p) => p.bundleSha256),
          entries.map((p) => p.item.bundleSha256),
        );
        for (const e of entries) {
          const b = await store.bundle(e.item.slug, new AbortController().signal);
          assert.equal(b.status, 200);
          const body = (await b.json()).data;
          assert.deepEqual(
            [body.code, body.css, body.bundleSha256],
            [e.code, e.css, e.item.bundleSha256],
          );
        }
      }
      await check([first]);
      let digest = await publish({ root, seed, expected, entries: [second] });
      await check([first, second]);
      const update = await fixture("second", "02", "immersive", "body{color:red}");
      digest = await publish({ root, expected: digest, entries: [update] });
      await check([first, update]);
      digest = await publish({ root, expected: digest, entries: [], drop: "second" });
      await check([first]);
      digest = await publish({ root, expected: digest, entries: [], drop: "sample" });
      await check([]);
      await publish({ root, expected: digest, entries: [first, second] });
      await check([first, second]);
      console.log("Legacy routes denied and local registry lifecycle passed");
      console.log(
        "PostgreSQL empty DB denied, admin migration OK, invalid uploads denied, loopback 200/403/403",
      );
    } finally {
      if (api.exitCode === null && api.signalCode === null) {
        const exited = once(api, "exit");
        api.kill();
        const timer = setTimeout(() => {
          if (api.exitCode === null && api.signalCode === null) api.kill("SIGKILL");
        }, 5000);
        await exited;
        clearTimeout(timer);
      }
    }
  } else console.log("SKIP fresh isolated PostgreSQL startup: STARTUP_TEST_URL unset");
} finally {
  trap.close();
  rmSync(upload, { recursive: true, force: true });
}
