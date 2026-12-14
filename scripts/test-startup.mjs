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
import { testPort } from "./test-ports.mjs";
if (process.argv.includes("--require-positive") && !process.env.STARTUP_TEST_URL)
  throw Error("Missing STARTUP_TEST_URL");
const local = "127.0.0.1";
let hits = 0;
const trap = createServer((s) => {
  hits++;
  s.destroy();
});
trap.listen(testPort(20), local);
await once(trap, "listening");
const free = createServer();
free.listen(testPort(21), local);
await once(free, "listening");
const port = free.address().port;
free.close();
const upload = mkdtempSync(join(tmpdir(), "dh-start-"));
const admin = "orchidcoralvioletwilderness";
const base = {
  NODE_ENV: "production",
  DATABASE_URL: `postgresql://member:fixture@127.0.0.1:${trap.address().port}/empty`,
  APP_ORIGIN: "https://suite.invalid",
  APP_RP_ID: "suite.invalid",
  AUTH_SECRET: "X".repeat(36),
  INTERNAL_PROXY_SECRET: "Y".repeat(36),
  API_HOST: local,
  API_PORT: String(port),
  UPLOAD_DIR: upload,
  BOOTSTRAP_ADMIN_INIT_PASSWORD: admin,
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
    env.BOOTSTRAP_ADMIN_INIT_PASSWORD,
    "Listening on",
  ])
    if (v) assert(!output.includes(v));
  return output;
}
try {
  await Promise.all(
    ["index", "db/migrate", "db/seed"].map(async (entry) => {
      for (const patch of [
        { AUTH_CHANNEL_POLICY: "dual" },
        { AUTH_CHANNEL_POLICY: "bearer_only" },
        { BOOTSTRAP_ADMIN_USERNAME: "" },
        { BOOTSTRAP_ADMIN_USERNAME: "", BOOTSTRAP_ADMIN_INIT_PASSWORD: "" },
        { BOOTSTRAP_ADMIN_INIT_PASSWORD: "测试管理员测试管理员测试管理员" },
        { BOOTSTRAP_ADMIN_USERNAME: "?" },
        { DATABASE_URL: "pglite://memory" },
      ])
        await run(entry, patch);
    }),
  );
  await run("db/seed", {});
  assert.equal(hits, 0);
  console.log("22 invalid startup cases, zero connections, no credentials logged");
  if (process.env.STARTUP_TEST_URL) {
    const url = new URL(process.env.STARTUP_TEST_URL);
    assert.equal(url.hostname, local);
    assert.equal(url.pathname, "/startup");
    const fresh = { DATABASE_URL: url.href, BOOTSTRAP_ADMIN_INIT_PASSWORD: "" };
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
    try {
      const endpoint = `http://127.0.0.1:${port}/api/v1/health`;
      let res;
      for (let i = 0; i < 300 && !res; i++) {
        await sleep(100);
        res = await fetch(endpoint).catch(() => undefined);
      }
      assert.equal(res?.status, 200);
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
      assert.equal(login.status, 200);
      assert(!login.headers.has("X-Daydream-Session-Token"));
      headers.Cookie = login.headers
        .getSetCookie()
        .find((v) => v.startsWith("__Host-dh_session="))
        .split(";")[0];
      for (const route of ["/api/docs", "/api/openapi.json"])
        assert.equal(
          (await fetch(endpoint.replace("/api/v1/health", route), { headers })).status,
          404,
        );
      async function check(entries) {
        const r = await fetch(urlFor("plugins/registry"), { headers });
        assert.equal(r.status, 200);
        const registry = (await r.json()).data;
        assert.deepEqual(
          registry.plugins.map((p) => p.bundleSha256),
          entries.map((p) => p.item.bundleSha256),
        );
        for (const e of entries) {
          const b = await fetch(urlFor(`plugins/${e.item.slug}/bundle`), { headers });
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
      console.log("Authenticated in-process fallback, add, edit, remove, empty, rollback passed");
      console.log(
        "PostgreSQL empty DB denied, admin migration OK, invalid uploads denied, loopback 200/403/403",
      );
    } finally {
      api.kill();
      if (api.exitCode === null) await once(api, "exit");
    }
  } else console.log("SKIP fresh isolated PostgreSQL startup: STARTUP_TEST_URL unset");
} finally {
  trap.close();
  rmSync(upload, { recursive: true, force: true });
}
