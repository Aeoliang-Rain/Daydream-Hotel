import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { render, verifySite } from "./render-nginx-conf.mjs";
import { testPort } from "./test-ports.mjs";

const work = mkdtempSync(join(tmpdir(), "dh-gateway-")).replaceAll("\\", "/");
const local = "127.0.0.1";
const marker = "secret-payload-marker";
const internal = "internal".repeat(5);
const auth = "auth".repeat(10);
const platform = [];
async function listen(log, offset) {
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    log.push({ body, headers: req.headers, url: req.url });

    res.writeHead(403, {
      "content-type": "application/json",
      "set-cookie": "test=ok; Secure; HttpOnly; Path=/; SameSite=Strict",
    });
    res.end('{"ok":false,"error":{"code":"FORBIDDEN_ROLE","message":"denied"}}');
  });
  server.listen(testPort(offset), local);
  await once(server, "listening");
  return server;
}
const api = await listen(platform, 10);
const free = await listen([], 11);
const port = free.address().port;
free.close();
const env = {
  APP_ORIGIN: "https://unit.invalid",
  AUTH_ORIGIN: "https://auth.unit.invalid",
  GIT_ORIGIN: "https://git.unit.invalid",
  OIDC_ISSUER_URL: "https://auth.unit.invalid/auth/v1/",
  INTERNAL_PROXY_SECRET: internal,
  AUTH_SECRET: auth,
  PLATFORM_ROOT: `${work}/platform`,
  MAX_UPLOAD_SIZE_MB: "1",
  API_LISTEN_PORT: api.address().port,
};
const options = { testPort: port };
function send(path, headers, method, body) {
  return new Promise((resolve, reject) => {
    const req = request({ host: local, port, path, headers, method, agent: false }, async (res) => {
      const chunks = [];
      for await (const chunk of res) chunks.push(chunk);
      resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString(),
      });
    });
    req.on("error", reject);
    req.end(body);
  });
}
const nginx = (...args) =>
  spawnSync("nginx", ["-p", `${work}/`, "-c", "nginx.conf", ...args], {
    cwd: work,
    encoding: "utf8",
    windowsHide: true,
  });
try {
  for (const dir of ["logs", "temp", "platform"]) mkdirSync(join(work, dir));
  writeFileSync(join(work, "platform/index.html"), "platform");
  const site = render(env, options);
  verifySite(site, env, options);
  assert.throws(() => verifySite(`${site}#`, env, options));
  for (const patch of [
    { APP_ORIGIN: "http://unit.invalid" },
    { INTERNAL_PROXY_SECRET: auth },
    { INTERNAL_PROXY_SECRET: "bad" },
    { PLATFORM_ROOT: "../bad" },
    { AUTH_CHANNEL_POLICY: "dual" },
    { AUTH_CHANNEL_POLICY: "bearer_only" },
    { MAX_UPLOAD_SIZE_MB: 26 },
    { API_LISTEN_PORT: 65536 },
  ])
    assert.throws(() => render({ ...env, ...patch }, options));
  const config = `worker_processes 1;
pid logs/nginx.pid;
error_log logs/error.log;
events {worker_connections 128;}
http {
access_log off;
client_body_temp_path temp/body;
proxy_temp_path temp/proxy;
fastcgi_temp_path temp/fastcgi;
uwsgi_temp_path temp/uwsgi;
scgi_temp_path temp/scgi;
${site}
}`;
  writeFileSync(join(work, "nginx.conf"), config);
  const check = nginx("-t");
  assert.equal(check.status, 0, check.stderr.replaceAll(internal, "***"));
  const effective = nginx("-T");
  assert.equal(effective.status, 0);
  assert(effective.stdout.replaceAll("\r\n", "\n").includes(site));
  const child = spawn("nginx", ["-p", `${work}/`, "-c", "nginx.conf", "-g", "daemon off;"], {
    cwd: work,
    windowsHide: true,
    stdio: "ignore",
  });
  try {
    for (let i = 0; i < 80; i++) {
      try {
        await send("/");
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 50));
      }
    }
    const page = await send("/account");
    assert.equal(page.body, "platform");
    assert.match(page.headers["content-security-policy"], /frame-src 'none'/);
    const valid = { origin: env.APP_ORIGIN, via: marker, forwarded: marker };
    const good = await send("/api/v1/auth/me", {
      ...valid,
      "x-real-ip": "bad",
      "x-forwarded-for": "bad",
      "x-forwarded-host": "bad",
      "x-forwarded-proto": "bad",
      "x-internal-proxy-secret": "wrong",
      cookie: "bad",
      Authorization: "Bearer valid",
    });
    assert.equal(good.status, 403);
    assert.equal(JSON.parse(good.body).error.code, "FORBIDDEN_ROLE");
    const h = platform.at(-1).headers;
    assert.equal(h["x-real-ip"], local);
    assert.equal(h["x-forwarded-for"], local);
    assert.equal(h["x-forwarded-proto"], "http");
    assert.equal(h["x-forwarded-host"], local);
    assert.equal(h["x-internal-proxy-secret"], internal);
    assert.equal(h.cookie, "bad");
    assert.equal(h.origin, env.APP_ORIGIN);
    assert(!h.forwarded && !h.via);
    assert.match(good.headers["set-cookie"][0], /SameSite=Strict/);
    assert.equal(h.authorization, "Bearer valid");
    assert.match(good.headers["cache-control"], /no-store/);
    const gateway = await send(
      "/api/v1/files/upload",
      valid,
      "POST",
      Buffer.alloc(1088 * 1024 + 1),
    );
    assert.equal(gateway.status, 413);
    for (const response of [page, good, gateway])
      assert(!("access-control-expose-headers" in response.headers));
    assert.equal(platform.length, 1);
    assert.equal((await send("/_share-target", valid, "POST", "")).status, 405);
    assert.equal(
      (await send("/api/v1/internal/catalog/provenance-drafts", valid, "POST", "")).status,
      404,
    );
    for (const [path, size] of [
      ["/api/v1/chat/media/upload", 11],
      ["/api/v1/catalog/packages/quarantine-upload", 16],
    ]) {
      assert.equal((await send(path, valid, "POST", Buffer.alloc(size * 1048576))).status, 403);
      assert.equal((await send(path, valid, "POST", Buffer.alloc(size * 1048576 + 1))).status, 413);
    }
    console.log("Nginx configuration, SPA, cookies, forwarding, API 403 and gateway 413 passed");
  } finally {
    nginx("-s", "stop");
    if (child.exitCode === null)
      await Promise.race([once(child, "exit"), new Promise((r) => setTimeout(r, 2000))]);
    if (child.exitCode === null) child.kill();
  }
  for (const name of ["access", "error"]) {
    const logs = readFileSync(join(work, `logs/daydream-${name}.log`), "utf8");
    for (const secret of [marker, internal, "Bearer valid"]) assert(!logs.includes(secret));
  }
} finally {
  api.close();
  rmSync(work, { recursive: true, force: true });
}
