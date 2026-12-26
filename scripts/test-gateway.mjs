import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request } from "node:http";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { guard } from "../deploy/rauthy/password-guard.mjs";
import { render, verifySite } from "./render-nginx-conf.mjs";
import { listenProbe } from "./test-ports.mjs";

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
    log.push({ body, headers: req.headers, method: req.method, url: req.url });
    if (req.url === "/internal/forgejo/window-auth") {
      if (
        req.method === "POST" &&
        req.headers["x-catalog-service"] === env.FORGE_CATALOG_TOKEN &&
        req.headers["x-forgejo-login-ticket"] === "valid-ticket"
      ) {
        res.writeHead(200, { "x-forgejo-user": "alice" });
        res.end();
        return;
      }
      res.writeHead(401);
      res.end();
      return;
    }

    res.writeHead(403, {
      "content-type": "application/json",
      "set-cookie": "test=ok; Secure; HttpOnly; Path=/; SameSite=Strict",
    });
    res.end('{"ok":false,"error":{"code":"FORBIDDEN_ROLE","message":"denied"}}');
  });
  await listenProbe(server, offset);
  return server;
}
async function upstream(log) {
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    log.push({
      bodyLength: body.length,
      body: body.length <= 4096 ? body : "",
      headers: req.headers,
      method: req.method,
      url: req.url,
    });
    if (req.url === "/internal/forgejo/window-auth") {
      if (
        req.method === "POST" &&
        req.headers["x-catalog-service"] === env.FORGE_CATALOG_TOKEN &&
        req.headers["x-forgejo-login-ticket"] === "valid-ticket"
      ) {
        res.writeHead(200, { "x-forgejo-user": "alice" });
        res.end();
        return;
      }
      res.writeHead(401);
      res.end();
      return;
    }
    if (req.url === "/user/login") {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ user: req.headers["x-webauth-user"] ?? "" }));
      return;
    }
    if (
      req.url === "/api/v1/port-probe" ||
      req.url === "/api/v1/repos/alice/demo/contents" ||
      req.url === "/alice/app.git/git-receive-pack"
    ) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
      return;
    }
    if (req.url === "/auth/v1/oidc/authorize?probe=csp") {
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "content-security-policy":
          "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; connect-src 'self'",
        "referrer-policy": "no-referrer",
        "x-frame-options": "SAMEORIGIN",
        "x-content-type-options": "nosniff",
      });
      res.end("<html>rauthy</html>");
      return;
    }
    if (
      req.url === "/auth/v1/static/spow-worker.js" ||
      req.url?.startsWith("/auth/v1/static/probe-")
    ) {
      res.writeHead(200, { "content-type": "text/javascript; charset=utf-8" });
      res.end("// worker");
      return;
    }
    if (
      req.url === "/auth/v1/.well-known/openid-configuration" ||
      req.url?.startsWith("/auth/v1/.well-known/openid-configuration?") ||
      req.url === "/.well-known/openid-configuration" ||
      req.url?.startsWith("/.well-known/openid-configuration?")
    ) {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end('{"issuer":"https://auth.unit.invalid/auth/v1/"}');
      return;
    }
    if (req.url === "/auth/v1/oidc/certs" || req.url?.startsWith("/auth/v1/oidc/certs?")) {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end('{"keys":[]}');
      return;
    }
    if (
      req.url === "/auth/v1/oidc/introspect" ||
      req.url?.startsWith("/auth/v1/oidc/introspect?")
    ) {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end('{"active":true}');
      return;
    }
    if (
      req.url === "/auth/v1/sessions" ||
      req.url?.startsWith("/auth/v1/sessions?") ||
      req.url?.startsWith("/auth/v1/sessions/")
    ) {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end("[]");
      return;
    }
    if (
      req.url === "/auth/v1/users" ||
      req.url?.startsWith("/auth/v1/users?") ||
      req.url?.startsWith("/auth/v1/users/")
    ) {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end("{}");
      return;
    }
    if (
      req.url?.startsWith("/auth/v1/_app/") ||
      req.url?.startsWith("/auth/v1/assets/") ||
      req.url?.startsWith("/auth/v1/theme/") ||
      req.url?.startsWith("/auth/v1/oidc/authorize?probe=burst")
    ) {
      res.writeHead(200, { "content-type": "text/javascript; charset=utf-8" });
      res.end("// ok");
      return;
    }
    res.writeHead(403, {
      "content-type": "application/json",
      "x-content-type-options": "nosniff",
      "set-cookie": "test=ok; Secure; HttpOnly; Path=/; SameSite=Strict",
    });
    res.end('{"ok":false,"error":{"code":"FORBIDDEN_ROLE","message":"denied"}}');
  });
  server.listen(0, local);
  await once(server, "listening");
  return server;
}
async function freePort() {
  const server = createServer();
  server.listen(0, local);
  await once(server, "listening");
  const value = server.address().port;
  server.close();
  await once(server, "close");
  return value;
}
const api = await listen(platform, 30);
const free = await listen([], 31);
const port = free.address().port;
await new Promise((resolve) => free.close(resolve));
const env = {
  APP_ORIGIN: "https://unit.invalid",
  AUTH_ORIGIN: "https://auth.unit.invalid",
  GIT_ORIGIN: "https://git.unit.invalid",
  OIDC_ISSUER_URL: "https://auth.unit.invalid/auth/v1/",
  INTERNAL_PROXY_SECRET: internal,
  AUTH_SECRET: auth,
  FORGE_CATALOG_TOKEN: "forge".repeat(8),
  PLATFORM_ROOT: `${work}/platform`,
  MAX_UPLOAD_SIZE_MB: "1",
  API_LISTEN_PORT: api.address().port,
};
const options = { testPort: port };
function sendTo(targetPort, path, headers, method, body) {
  return new Promise((resolve, reject) => {
    const req = request(
      { host: local, port: targetPort, path, headers, method, agent: false },
      async (res) => {
        const chunks = [];
        for await (const chunk of res) chunks.push(chunk);
        resolve({
          status: res.statusCode,
          headers: res.headers,
          rawHeaders: res.rawHeaders,
          body: Buffer.concat(chunks).toString(),
        });
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}
const send = (path, headers, method, body) => sendTo(port, path, headers, method, body);
function sendRawHost(targetPort, path, hostHeader, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const lines = [`GET ${path} HTTP/1.1`, `Host: ${hostHeader}`];
    for (const [k, v] of Object.entries(extraHeaders)) lines.push(`${k}: ${v}`);
    lines.push("Connection: close", "", "");
    const socket = connect({ host: local, port: targetPort }, () => {
      socket.write(lines.join("\r\n"));
    });
    const chunks = [];
    socket.on("data", (chunk) => chunks.push(chunk));
    socket.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8");
      const match = /^HTTP\/\d\.\d (\d{3})\b/.exec(text);
      resolve({ status: match ? Number(match[1]) : 0, raw: text });
    });
    socket.on("error", reject);
  });
}
async function withLiveNginx(siteConfig, targetPort, fn, extraDirs = []) {
  const dir = mkdtempSync(join(tmpdir(), "dh-gateway-port-")).replaceAll("\\", "/");
  let proc;
  try {
    for (const sub of ["logs", "temp", ...extraDirs]) mkdirSync(join(dir, sub));
    if (extraDirs.includes("platform")) writeFileSync(join(dir, "platform/index.html"), "platform");
    writeFileSync(
      join(dir, "nginx.conf"),
      `worker_processes 1;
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
${siteConfig}
}`,
    );
    const check = nginxAt(dir, "-t");
    assert.equal(check.status, 0, check.stderr.replaceAll(internal, "***"));
    proc = spawn("nginx", ["-p", `${dir}/`, "-c", "nginx.conf", "-g", "daemon off;"], {
      cwd: dir,
      windowsHide: true,
      stdio: "ignore",
    });
    for (let i = 0; i < 80; i++) {
      try {
        await sendRawHost(targetPort, "/", "127.0.0.1:65534");
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 50));
      }
    }
    return await fn(dir);
  } finally {
    if (proc) {
      nginxAt(dir, "-s", "stop");
      if (proc.exitCode === null)
        await Promise.race([once(proc, "exit"), new Promise((r) => setTimeout(r, 2000))]);
      if (proc.exitCode === null) proc.kill();
    }
    rmSync(dir, { recursive: true, force: true });
  }
}
const rawHeaderCount = (rawHeaders, name) => {
  let count = 0;
  for (let i = 0; i < rawHeaders.length; i += 2)
    if (rawHeaders[i].toLowerCase() === name.toLowerCase()) count++;
  return count;
};
const nginxAt = (dir, ...args) =>
  spawnSync("nginx", ["-p", `${dir}/`, "-c", "nginx.conf", ...args], {
    cwd: dir,
    encoding: "utf8",
    windowsHide: true,
  });
const nginx = (...args) => nginxAt(work, ...args);
try {
  for (const dir of ["logs", "temp", "platform"]) mkdirSync(join(work, dir));
  writeFileSync(join(work, "platform/index.html"), "platform");
  const site = render(env, options);
  verifySite(site, env, options);
  assert.throws(() => verifySite(`${site}#`, env, options));
  assert.match(site, /location = \/_internal\/forgejo\/window-auth \{/);
  assert.match(site, /location = \/_daydream\/forgejo\/login \{/);
  assert.match(site, /auth_request \/_internal\/forgejo\/window-auth;/);
  assert.match(site, /proxy_set_header X-WEBAUTH-USER \$forge_user;/);
  assert.match(site, /limit_except GET \{ deny all; \}/);
  assert.match(site, /set \$daydream_allowed_port \$server_port;/);
  const noForgeEnv = { ...env, FORGE_CATALOG_TOKEN: undefined };
  const noForgeSite = render(noForgeEnv, options);
  verifySite(noForgeSite, noForgeEnv, options);
  assert.match(noForgeSite, /location = \/_internal\/forgejo\/window-auth \{\s*return 404;/);
  for (const patch of [
    { APP_ORIGIN: "http://unit.invalid" },
    { INTERNAL_PROXY_SECRET: auth },
    { INTERNAL_PROXY_SECRET: "bad" },
    { PLATFORM_ROOT: "../bad" },
    { AUTH_CHANNEL_POLICY: "dual" },
    { AUTH_CHANNEL_POLICY: "bearer_only" },
    { MAX_UPLOAD_SIZE_MB: 26 },
    { API_LISTEN_PORT: 65536 },
    { PUBLIC_PORT: "0" },
    { PUBLIC_PORT: "65536" },
    { PUBLIC_PORT: "99999" },
    { PUBLIC_PORT: "abc" },
    { PUBLIC_PORT: "8443 " },
    { APP_PUBLIC_PORT: "0" },
    { AUTH_PUBLIC_PORT: "65536" },
    { GIT_PUBLIC_PORT: "abc" },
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
    // Same-port allow, bare-Host/forged port 421, and malformed port 400 on default gateway template
    assert.equal((await sendRawHost(port, "/account", `127.0.0.1:${port}`)).status, 200);
    assert.equal((await sendRawHost(port, "/account", `unit.invalid:${port}`)).status, 200);
    for (const forged of [
      "unit.invalid",
      "127.0.0.1",
      "auth.unit.invalid",
      "git.unit.invalid",
      "unit.invalid:80",
      "unit.invalid:443",
      "unit.invalid:65534",
      "127.0.0.1:65534",
      "auth.unit.invalid:65534",
      "git.unit.invalid:65534",
    ]) {
      assert.equal((await sendRawHost(port, "/account", forged)).status, 421, forged);
    }
    for (const malformed of [
      "unit.invalid:0",
      "unit.invalid:0443",
      "unit.invalid:65536",
      "unit.invalid:99999",
      "unit.invalid:abc",
      "unit.invalid:",
      "127.0.0.1:0",
      "127.0.0.1:99999",
      "auth.unit.invalid:99999",
      "git.unit.invalid:0",
    ]) {
      assert.equal((await sendRawHost(port, "/account", malformed)).status, 400, malformed);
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

  // Mapped external ports on three-origin gateway template:
  // App: container port mapping (:8443 -> nginx :mappedPort)
  // Auth: upstream TLS termination (https://auth.unit.invalid / :443 -> nginx :mappedPort)
  // Git: independent per-server mapped port (:9443 -> nginx :mappedPort)
  const gwAuthLog = [];
  const gwGitLog = [];
  const gwAuthServer = await upstream(gwAuthLog);
  const gwGitServer = await upstream(gwGitLog);
  try {
    const mappedPort = await freePort();
    assert.notEqual(mappedPort, 8443);
    assert.notEqual(mappedPort, 443);
    assert.notEqual(mappedPort, 9443);
    const mappedEnv = {
      ...env,
      AUTH_LISTEN_PORT: String(gwAuthServer.address().port),
      GIT_LISTEN_PORT: String(gwGitServer.address().port),
      PUBLIC_PORT: "8443",
      AUTH_PUBLIC_PORT: "443",
      GIT_PUBLIC_PORT: "9443",
    };
    const mappedOptions = { testPort: String(mappedPort) };
    const mappedSite = render(mappedEnv, mappedOptions);
    verifySite(mappedSite, mappedEnv, mappedOptions);
    assert.match(mappedSite, /set \$daydream_allowed_port 8443;/);
    assert.match(mappedSite, /set \$daydream_allowed_port 443;/);
    assert.match(mappedSite, /set \$daydream_allowed_port 9443;/);
    await withLiveNginx(mappedSite, mappedPort, async () => {
      // App (:8443 — bare Host implies 443 and must be rejected with 421)
      assert.equal((await sendRawHost(mappedPort, "/account", "unit.invalid:8443")).status, 200);
      for (const rejected of [
        "unit.invalid",
        "unit.invalid:80",
        "unit.invalid:443",
        `unit.invalid:${mappedPort}`,
        "unit.invalid:65534",
      ])
        assert.equal((await sendRawHost(mappedPort, "/account", rejected)).status, 421, rejected);
      for (const bad of ["unit.invalid:0", "unit.invalid:99999", "unit.invalid:abc"])
        assert.equal((await sendRawHost(mappedPort, "/account", bad)).status, 400, bad);
      // Auth (:443 upstream TLS termination: both bare host and explicit :443 allowed; :80 rejected)
      assert.equal(
        (await sendRawHost(mappedPort, "/api/v1/port-probe", "auth.unit.invalid")).status,
        200,
      );
      assert.equal(
        (await sendRawHost(mappedPort, "/api/v1/port-probe", "auth.unit.invalid:443")).status,
        200,
      );
      assert.equal(gwAuthLog.at(-1).headers.host, "auth.unit.invalid:443");
      // Auth vhost clears Via/Forwarded and overwrites X-Forwarded-Host with $host.
      const authHeaderProbe = await sendTo(mappedPort, "/auth/v1/oidc/certs", {
        host: "auth.unit.invalid",
        via: marker,
        forwarded: marker,
        "x-forwarded-host": "evil.invalid",
      });
      assert.equal(authHeaderProbe.status, 200);
      assert.equal(gwAuthLog.at(-1).headers.via, undefined);
      assert.equal(gwAuthLog.at(-1).headers.forwarded, undefined);
      assert.equal(gwAuthLog.at(-1).headers["x-forwarded-host"], "auth.unit.invalid");
      // Rauthy auth vhost must preserve upstream CSP, never inject default-src 'self' fallback on
      // JS/WASM/worker responses, and emit a single strict-origin-when-cross-origin Referrer-Policy.
      const authHtml = await sendTo(mappedPort, "/auth/v1/oidc/authorize?probe=csp", {
        host: "auth.unit.invalid",
      });
      assert.equal(authHtml.status, 200);
      assert.equal(rawHeaderCount(authHtml.rawHeaders, "Content-Security-Policy"), 1);
      assert.equal(
        authHtml.headers["content-security-policy"],
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; connect-src 'self'",
      );
      assert.equal(rawHeaderCount(authHtml.rawHeaders, "Referrer-Policy"), 1);
      assert.equal(authHtml.headers["referrer-policy"], "strict-origin-when-cross-origin");
      assert.equal(rawHeaderCount(authHtml.rawHeaders, "X-Frame-Options"), 1);
      assert.equal(authHtml.headers["x-frame-options"], "DENY");
      assert.equal(rawHeaderCount(authHtml.rawHeaders, "X-Content-Type-Options"), 1);
      assert.equal(authHtml.headers["x-content-type-options"], "nosniff");
      const authWorker = await sendTo(mappedPort, "/auth/v1/static/spow-worker.js", {
        host: "auth.unit.invalid",
      });
      assert.equal(authWorker.status, 200);
      assert.equal(authWorker.headers["content-security-policy"], undefined);
      assert.equal(authWorker.headers["referrer-policy"], "strict-origin-when-cross-origin");
      // Rauthy cold load bursts static assets + OIDC discovery/JWKS across /_app/, /assets/,
      // /static/, /theme/, /.well-known/openid-configuration, /auth/v1/oidc/certs (must not 429).
      const staticPaths = [
        (i) => `/auth/v1/_app/immutable/chunks/chunk-${i}.js`,
        (i) => `/auth/v1/assets/miantsuki/gate/identity-${i}.mjs`,
        (i) => `/auth/v1/static/probe-${i}.js`,
        (i) => `/auth/v1/theme/rauthy-${i}.css`,
        (i) => `/auth/v1/.well-known/openid-configuration?i=${i}`,
        (i) => `/.well-known/openid-configuration?i=${i}`,
        (i) => `/auth/v1/oidc/certs?i=${i}`,
      ];
      const staticBurst = [];
      for (let wave = 0; wave < 2; wave++) {
        staticBurst.push(
          ...(await Promise.all(
            Array.from({ length: 35 }, (_, j) => {
              const i = wave * 35 + j;
              return sendTo(mappedPort, staticPaths[i % staticPaths.length](i), {
                host: "auth.unit.invalid",
              });
            }),
          )),
        );
      }
      assert.equal(
        staticBurst.filter((r) => r.status === 200).length,
        70,
        `expected 70x 200 on auth static/metadata burst, got ${staticBurst.map((r) => r.status).join(",")}`,
      );
      for (const r of staticBurst) {
        assert.equal(r.headers["content-security-policy"], undefined);
        assert.equal(r.headers["referrer-policy"], "strict-origin-when-cross-origin");
        assert.equal(r.headers["x-frame-options"], "DENY");
        assert.equal(r.headers["x-content-type-options"], "nosniff");
      }
      // Non-GET/HEAD writes to static/discovery/JWKS routes are denied; GET to introspect is denied.
      for (const [denyMethod, denyPath] of [
        ["POST", "/auth/v1/_app/immutable/chunks/test.js"],
        ["POST", "/auth/v1/static/spow-worker.js"],
        ["POST", "/auth/v1/.well-known/openid-configuration"],
        ["POST", "/.well-known/openid-configuration"],
        ["POST", "/auth/v1/oidc/certs"],
        ["GET", "/auth/v1/oidc/introspect"],
      ]) {
        assert.equal(
          (
            await sendTo(
              mappedPort,
              denyPath,
              { host: "auth.unit.invalid" },
              denyMethod,
              denyMethod === "POST" ? "" : undefined,
            )
          ).status,
          403,
          `${denyMethod} ${denyPath}`,
        );
      }
      // Admin session pagination/revocation, user creation (POST /auth/v1/users), single-segment
      // user lookups (/auth/v1/users/{sub}), and OIDC introspection (POST /auth/v1/oidc/introspect)
      // sustain 300 mixed authenticated internal requests without tripping 429.
      const adminBurst = [];
      for (let wave = 0; wave < 10; wave++) {
        const batch = await Promise.all(
          Array.from({ length: 30 }, (_, j) => {
            const idx = wave * 30 + j;
            if (idx % 6 === 0) {
              return sendTo(
                mappedPort,
                `/auth/v1/sessions/user-sub-${idx}`,
                { host: "auth.unit.invalid", authorization: "API-Key test-token" },
                "DELETE",
              );
            }
            if (idx % 6 === 1 || idx % 6 === 2) {
              return sendTo(
                mappedPort,
                "/auth/v1/users/user-123",
                {
                  host: "auth.unit.invalid",
                  authorization: "API-Key test-token",
                  "content-type": "application/json",
                },
                idx % 6 === 2 ? "PUT" : "GET",
                idx % 6 === 2 ? '{"enabled":false}' : undefined,
              );
            }
            if (idx % 6 === 3) {
              return sendTo(
                mappedPort,
                `/auth/v1/users?i=${idx}`,
                {
                  host: "auth.unit.invalid",
                  authorization: "API-Key test-token",
                  "content-type": "application/json",
                },
                "POST",
                '{"email":"u@example.test"}',
              );
            }
            if (idx % 6 === 4) {
              return sendTo(
                mappedPort,
                `/auth/v1/oidc/introspect?i=${idx}`,
                {
                  host: "auth.unit.invalid",
                  authorization: "Basic ZGF5ZHJlYW0td2ViOnNlY3JldA==",
                  "content-type": "application/x-www-form-urlencoded",
                },
                "POST",
                "token=abc",
              );
            }
            return sendTo(
              mappedPort,
              `/auth/v1/sessions?session_state=Auth&page=${idx}`,
              { host: "auth.unit.invalid", authorization: "API-Key test-token" },
              "GET",
            );
          }),
        );
        adminBurst.push(...batch);
      }
      assert.equal(
        adminBurst.filter((r) => r.status === 200).length,
        300,
        `expected 300x 200 on auth admin mixed burst, got ${adminBurst
          .filter((r) => r.status !== 200)
          .map((r) => r.status)
          .join(",")}`,
      );
      for (const r of adminBurst) {
        assert.equal(r.headers["content-security-policy"], undefined);
        assert.equal(r.headers["referrer-policy"], "strict-origin-when-cross-origin");
        assert.equal(r.headers["x-frame-options"], "DENY");
        assert.equal(r.headers["x-content-type-options"], "nosniff");
      }
      // Unauthenticated bursts to admin/introspect endpoints fall back to strict 10r/s burst=30 -> 429.
      const unauthAdminBurst = [];
      for (let wave = 0; wave < 2; wave++) {
        unauthAdminBurst.push(
          ...(await Promise.all(
            Array.from({ length: 20 }, (_, j) => {
              const i = wave * 20 + j;
              return sendTo(
                mappedPort,
                `/auth/v1/users?unauth=${i}`,
                { host: "auth.unit.invalid", "content-type": "application/json" },
                "POST",
                "{}",
              );
            }),
          )),
        );
      }
      assert(
        unauthAdminBurst.every((r) => r.status === 200 || r.status === 429),
        `unexpected status on unauthenticated POST /auth/v1/users: ${unauthAdminBurst.map((r) => r.status).join(",")}`,
      );
      assert(
        unauthAdminBurst.some((r) => r.status === 429),
        `expected 429 on unauthenticated POST /auth/v1/users, got ${unauthAdminBurst.map((r) => r.status).join(",")}`,
      );
      // Authenticated internal POST /auth/v1/users and introspect still succeed after unauth bucket trips.
      assert.equal(
        (
          await sendTo(
            mappedPort,
            "/auth/v1/users",
            {
              host: "auth.unit.invalid",
              authorization: "API-Key test-token",
              "content-type": "application/json",
            },
            "POST",
            "{}",
          )
        ).status,
        200,
      );
      assert.equal(
        (
          await sendTo(
            mappedPort,
            "/auth/v1/oidc/introspect",
            {
              host: "auth.unit.invalid",
              authorization: "Basic ZGF5ZHJlYW0td2ViOnNlY3JldA==",
              "content-type": "application/x-www-form-urlencoded",
            },
            "POST",
            "token=abc",
          )
        ).status,
        200,
      );
      // Public self-registration, reset request, two-segment user sub-routes, and OIDC auth
      // must all remain on strict brute-force burst=30 protection -> >31 triggers 429.
      for (const sensitive of [
        { path: "/auth/v1/users/register", method: "POST", body: "{}" },
        { path: "/auth/v1/users/request_reset", method: "POST", body: "{}" },
        { path: "/auth/v1/users/user-123/password_reset", method: "POST", body: "{}" },
        { path: "/auth/v1/oidc/authorize?probe=burst", method: "GET", body: undefined },
      ]) {
        const sensitiveBurst = [];
        for (let i = 0; i < 36; i++) {
          const sep = sensitive.path.includes("?") ? "&" : "?";
          sensitiveBurst.push(
            await sendTo(
              mappedPort,
              `${sensitive.path}${sep}i=${i}`,
              { host: "auth.unit.invalid", "content-type": "application/json" },
              sensitive.method,
              sensitive.body,
            ),
          );
        }
        assert(
          sensitiveBurst.every((r) => r.status === 200 || r.status === 429),
          `unexpected status on ${sensitive.path}: ${sensitiveBurst.map((r) => r.status).join(",")}`,
        );
        assert(
          sensitiveBurst.some((r) => r.status === 429),
          `expected 429 on ${sensitive.path}, got ${sensitiveBurst.map((r) => r.status).join(",")}`,
        );
      }
      // Even after daydream_auth is exhausted at 429, isolated daydream_auth_admin still serves 200.
      assert.equal(
        (
          await sendTo(mappedPort, "/auth/v1/users/user-123", {
            host: "auth.unit.invalid",
            authorization: "API-Key test-token",
          })
        ).status,
        200,
      );
      for (const rejected of [
        "auth.unit.invalid:80",
        `auth.unit.invalid:${mappedPort}`,
        "auth.unit.invalid:65534",
      ])
        assert.equal(
          (await sendRawHost(mappedPort, "/api/v1/port-probe", rejected)).status,
          421,
          rejected,
        );
      for (const bad of ["auth.unit.invalid:0", "auth.unit.invalid:99999", "auth.unit.invalid:abc"])
        assert.equal((await sendRawHost(mappedPort, "/api/v1/port-probe", bad)).status, 400, bad);
      // Git (:9443 independent override — bare Host, :80, :443, :8443 all rejected)
      assert.equal(
        (await sendRawHost(mappedPort, "/api/v1/port-probe", "git.unit.invalid:9443")).status,
        200,
      );
      assert.equal(gwGitLog.at(-1).headers.host, "git.unit.invalid:9443");
      const gitProbe = await sendTo(mappedPort, "/api/v1/port-probe", {
        host: "git.unit.invalid:9443",
        via: marker,
        forwarded: marker,
        "x-forwarded-host": "evil.invalid",
      });
      assert.equal(gitProbe.status, 200);
      assert.equal(gwGitLog.at(-1).headers.via, undefined);
      assert.equal(gwGitLog.at(-1).headers.forwarded, undefined);
      assert.equal(gwGitLog.at(-1).headers["x-forwarded-host"], "git.unit.invalid");
      assert.equal(
        gitProbe.headers["content-security-policy"],
        "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
      );
      assert.equal(gitProbe.headers["referrer-policy"], "no-referrer");
      // Git server allows up to 16 MiB Smart HTTP push bodies and rejects 16 MiB + 1 with 413.
      assert.equal(
        (
          await sendTo(
            mappedPort,
            "/alice/app.git/git-receive-pack",
            { host: "git.unit.invalid:9443" },
            "POST",
            Buffer.alloc(2 * 1048576),
          )
        ).status,
        200,
      );
      assert.equal(
        (
          await sendTo(
            mappedPort,
            "/alice/app.git/git-receive-pack",
            { host: "git.unit.invalid:9443" },
            "POST",
            Buffer.alloc(16 * 1048576 + 1),
          )
        ).status,
        413,
      );
      // Three-origin /_daydream/forgejo/login clears Via/X-Forwarded-Host, injects X-WEBAUTH-USER,
      // denies non-GET, and rate-limits bursts with 429 BEFORE invoking /_internal/forgejo/window-auth.
      assert.equal(
        (
          await sendTo(
            mappedPort,
            "/_daydream/forgejo/login",
            { host: "git.unit.invalid:9443" },
            "POST",
            "",
          )
        ).status,
        403,
      );
      const authBeforeForgeLogin = platform.filter(
        (e) => e.url === "/internal/forgejo/window-auth",
      ).length;
      const forgeLoginOk = await sendTo(mappedPort, "/_daydream/forgejo/login", {
        host: "git.unit.invalid:9443",
        via: marker,
        forwarded: marker,
        "x-forwarded-host": "evil.invalid",
        "x-webauth-user": "spoofed",
        "x-forgejo-login-ticket": "valid-ticket",
      });
      assert.equal(forgeLoginOk.status, 200);
      assert.deepEqual(JSON.parse(forgeLoginOk.body), { user: "alice" });
      assert.equal(
        platform.filter((e) => e.url === "/internal/forgejo/window-auth").length,
        authBeforeForgeLogin + 1,
      );
      const forgeInternalReq = platform.at(-1).headers;
      assert.equal(forgeInternalReq.via, undefined);
      assert.equal(forgeInternalReq.forwarded, undefined);
      assert.equal(forgeInternalReq["x-forwarded-host"], "git.unit.invalid");
      assert.equal(forgeInternalReq["x-webauth-user"], undefined);
      const forgeLoginUpstream = gwGitLog.at(-1).headers;
      assert.equal(forgeLoginUpstream.via, undefined);
      assert.equal(forgeLoginUpstream.forwarded, undefined);
      assert.equal(forgeLoginUpstream["x-forwarded-host"], "git.unit.invalid");
      assert.equal(forgeLoginUpstream["x-webauth-user"], "alice");
      assert.equal(forgeLoginUpstream["x-forgejo-login-ticket"], undefined);
      assert.equal(forgeLoginUpstream["x-catalog-service"], undefined);
      const authBeforeForgeBurst = platform.filter(
        (e) => e.url === "/internal/forgejo/window-auth",
      ).length;
      const forgeLoginBurst = await Promise.all(
        Array.from({ length: 24 }, (_, i) =>
          sendTo(mappedPort, `/_daydream/forgejo/login?i=${i}`, {
            host: "git.unit.invalid:9443",
            "x-forgejo-login-ticket": "invalid-ticket",
          }),
        ),
      );
      const forge429Count = forgeLoginBurst.filter((r) => r.status === 429).length;
      const forgePassedCount = forgeLoginBurst.filter((r) => r.status === 401).length;
      assert(
        forge429Count > 0,
        `expected 429 on /_daydream/forgejo/login burst, got ${forgeLoginBurst.map((r) => r.status).join(",")}`,
      );
      assert.equal(forge429Count + forgePassedCount, 24);
      assert.equal(
        platform.filter((e) => e.url === "/internal/forgejo/window-auth").length -
          authBeforeForgeBurst,
        forgePassedCount,
      );
      for (const rejected of [
        "git.unit.invalid",
        "git.unit.invalid:80",
        "git.unit.invalid:443",
        "git.unit.invalid:8443",
        "git.unit.invalid:65534",
      ])
        assert.equal(
          (await sendRawHost(mappedPort, "/api/v1/port-probe", rejected)).status,
          421,
          rejected,
        );
      for (const bad of ["git.unit.invalid:0", "git.unit.invalid:99999", "git.unit.invalid:abc"])
        assert.equal((await sendRawHost(mappedPort, "/api/v1/port-probe", bad)).status, 400, bad);
    });
    console.log(
      "Gateway mapped external ports (8443/443/9443), forged 421 and malformed 400 passed",
    );
  } finally {
    gwAuthServer.close();
    gwGitServer.close();
  }

  const singleWork = mkdtempSync(join(tmpdir(), "dh-gateway-single-")).replaceAll("\\", "/");
  const platformLog = [];
  const authLog = [];
  const gitLog = [];
  let platformServer;
  let authServer;
  let gitServer;
  let singleChild;
  try {
    for (const dir of ["logs", "temp"]) mkdirSync(join(singleWork, dir));
    platformServer = await upstream(platformLog);
    authServer = await upstream(authLog);
    gitServer = await upstream(gitLog);
    const singlePort = await freePort();
    const singleEnv = {
      APP_ORIGIN: "https://hotel.example.test",
      AUTH_ORIGIN: "https://hotel.example.test",
      GIT_ORIGIN: "https://hotel.example.test",
      OIDC_ISSUER_URL: "https://hotel.example.test/auth/v1/",
      SINGLE_ORIGIN_NATIVE: "true",
      AUTH_INTERNAL_ORIGIN: "http://127.0.0.1:13001",
      GIT_INTERNAL_ORIGIN: "http://127.0.0.1:13002",
      INTERNAL_PROXY_SECRET: internal,
      AUTH_SECRET: auth,
      FORGE_CATALOG_TOKEN: "forge".repeat(8),
      MAX_UPLOAD_SIZE_MB: "1",
      API_LISTEN_PORT: String(platformServer.address().port),
      AUTH_LISTEN_PORT: String(authServer.address().port),
      GIT_LISTEN_PORT: String(gitServer.address().port),
    };
    const singleOptions = { testPort: String(singlePort) };
    const singleSite = render(singleEnv, singleOptions);
    verifySite(singleSite, singleEnv, singleOptions);
    assert.throws(() => verifySite(`${singleSite}#`, singleEnv, singleOptions));
    assert.match(singleSite, /location = \/_internal\/forgejo\/window-auth \{/);
    assert.match(singleSite, /auth_request \/_internal\/forgejo\/window-auth;/);
    assert.match(singleSite, /proxy_set_header Cookie \$daydream_cookie;/);
    assert.match(singleSite, /set \$daydream_allowed_port \$server_port;/);
    for (const patch of [
      { SINGLE_ORIGIN_NATIVE: "yes" },
      { SINGLE_ORIGIN_NATIVE: "false" },
      { AUTH_ORIGIN: "https://auth.hotel.example.test" },
      { GIT_ORIGIN: "https://git.hotel.example.test" },
      { OIDC_ISSUER_URL: "https://hotel.example.test/auth/v1" },
      { AUTH_INTERNAL_ORIGIN: "http://127.0.0.1:13001/path" },
      { GIT_INTERNAL_ORIGIN: "ftp://127.0.0.1:13002" },
      { APP_ORIGIN: "http://hotel.example.test" },
      { INTERNAL_PROXY_SECRET: auth },
      { MAX_UPLOAD_SIZE_MB: "26" },
      { PUBLIC_PORT: "0" },
      { PUBLIC_PORT: "65536" },
      { PUBLIC_PORT: "99999" },
      { PUBLIC_PORT: "abc" },
      { PUBLIC_PORT: "8443", AUTH_PUBLIC_PORT: "443" },
    ])
      assert.throws(() => render({ ...singleEnv, ...patch }, singleOptions), JSON.stringify(patch));
    writeFileSync(
      join(singleWork, "nginx.conf"),
      `worker_processes 1;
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
${singleSite}
}`,
    );
    const check = nginxAt(singleWork, "-t");
    assert.equal(check.status, 0, check.stderr.replaceAll(internal, "***"));
    singleChild = spawn(
      "nginx",
      ["-p", `${singleWork}/`, "-c", "nginx.conf", "-g", "daemon off;"],
      { cwd: singleWork, windowsHide: true, stdio: "ignore" },
    );
    for (let i = 0; i < 80; i++) {
      try {
        await sendTo(singlePort, "/", {});
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 50));
      }
    }
    const singleSend = (path, headers, method, body) =>
      sendTo(singlePort, path, headers, method, body);
    const platformResponse = await singleSend("/api/v1/health", {
      "x-gateway-route": "platform",
      "x-daydream-route": "git",
      "x-daydream-client": "native-rust/2",
      "x-internal-proxy-secret": "wrong",
      "x-real-ip": "bad",
      "x-forwarded-for": "bad",
      "x-forwarded-host": "bad",
      "x-forwarded-proto": "bad",
      forwarded: marker,
      via: marker,
      cookie: [
        "__Host-dh_session=session",
        "__Host-dh_oidc_tx=transaction",
        "RauthySession=rauthy",
        "rauthy_session=legacy",
        "i_like_gitea=forge",
        "_csrf=git-csrf",
        "_flash=git-flash",
        "lang=zh-CN",
      ].join("; "),
    });
    assert.equal(platformResponse.status, 403);
    assert.equal(JSON.parse(platformResponse.body).error.code, "FORBIDDEN_ROLE");
    assert.match(platformResponse.headers["cache-control"], /no-store/);
    assert.equal(rawHeaderCount(platformResponse.rawHeaders, "X-Content-Type-Options"), 1);
    assert.equal(platformResponse.headers["x-content-type-options"], "nosniff");
    assert.equal(platformResponse.headers["referrer-policy"], "no-referrer");
    assert.match(platformResponse.headers["content-security-policy"], /connect-src 'self' blob:/);
    assert.equal(platformLog.length, 1);
    let h = platformLog[0].headers;
    assert.equal(platformLog[0].url, "/api/v1/health");
    assert.equal(h["x-real-ip"], local);
    assert.equal(h["x-forwarded-for"], local);
    assert.equal(h["x-forwarded-proto"], "http");
    assert.equal(h["x-forwarded-host"], local);
    assert.equal(h.host, local);
    assert.equal(h["x-internal-proxy-secret"], internal);
    assert.equal(h.cookie, undefined);
    assert.equal(h["x-daydream-client"], "native-rust/2");
    assert(!("x-gateway-route" in h) && !("x-daydream-route" in h));
    assert(!("forwarded" in h) && !("via" in h));

    const rauthyCookies = [
      "RauthySession=keep",
      "RauthyCsrf=csrf",
      "RauthySessionMfa=mfa",
      "RauthyDevice=device",
      "rauthy_session=legacy",
    ].join("; ");
    const authResponse = await singleSend("/api/v1/health", {
      "x-gateway-route": "auth",
      "x-daydream-client": "native-rust/2",
      "x-internal-proxy-secret": internal,
      "x-forwarded-for": "bad",
      "x-forwarded-host": "evil.invalid",
      forwarded: marker,
      via: marker,
      cookie: rauthyCookies,
    });
    assert.equal(authResponse.status, 403);
    assert.match(authResponse.headers["cache-control"], /no-store/);
    h = authLog.at(-1).headers;
    assert.equal(authLog.at(-1).url, "/api/v1/health");
    assert.equal(h.host, `${local}:${singlePort}`);
    assert.equal(h["x-forwarded-for"], local);
    assert.equal(h["x-forwarded-host"], local);
    assert(!("forwarded" in h) && !("via" in h));
    assert.equal(h.cookie, rauthyCookies);
    assert.equal(h["x-daydream-client"], "native-rust/2");
    assert(!("x-gateway-route" in h));
    assert(!("x-daydream-route" in h));
    assert(!("x-internal-proxy-secret" in h));

    let before = authLog.length;
    const authStatic = await singleSend("/auth/v1/static/app.css", {
      "x-gateway-route": "auth",
    });
    assert.equal(authStatic.status, 403);
    assert.equal(authLog.length, before + 1);
    assert.equal(authLog.at(-1).url, "/auth/v1/static/app.css");
    assert.equal(authStatic.headers["content-security-policy"], undefined);
    assert.equal(authStatic.headers["referrer-policy"], "strict-origin-when-cross-origin");

    const singleAuthHtml = await singleSend("/auth/v1/oidc/authorize?probe=csp", {
      "x-gateway-route": "auth",
    });
    assert.equal(singleAuthHtml.status, 200);
    assert.equal(rawHeaderCount(singleAuthHtml.rawHeaders, "Content-Security-Policy"), 1);
    assert.equal(
      singleAuthHtml.headers["content-security-policy"],
      "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; connect-src 'self'",
    );
    assert.equal(rawHeaderCount(singleAuthHtml.rawHeaders, "Referrer-Policy"), 1);
    assert.equal(singleAuthHtml.headers["referrer-policy"], "strict-origin-when-cross-origin");
    const singleAuthWorker = await singleSend("/auth/v1/static/spow-worker.js", {
      "x-gateway-route": "auth",
    });
    assert.equal(singleAuthWorker.status, 200);
    assert.equal(singleAuthWorker.headers["content-security-policy"], undefined);
    assert.equal(singleAuthWorker.headers["referrer-policy"], "strict-origin-when-cross-origin");

    before = authLog.length;
    const authAsset = await singleSend("/assets/auth-login.js", {
      "x-gateway-route": "auth",
    });
    assert.equal(authAsset.status, 403);
    assert.equal(authLog.length, before + 1);
    assert.equal(authLog.at(-1).url, "/assets/auth-login.js");

    before = authLog.length;
    const authPost = await singleSend(
      "/auth/v1/oidc/token",
      {
        "x-gateway-route": "auth",
        "content-type": "application/x-www-form-urlencoded",
        cookie: "RauthySession=keep; RauthyCsrf=csrf",
      },
      "POST",
      "grant_type=authorization_code&code=abc",
    );
    assert.equal(authPost.status, 403);
    assert.equal(authLog.length, before + 1);
    assert.equal(authLog.at(-1).url, "/auth/v1/oidc/token");
    assert.equal(authLog.at(-1).body, "grant_type=authorization_code&code=abc");
    assert.equal(authLog.at(-1).headers.cookie, "RauthySession=keep; RauthyCsrf=csrf");

    before = authLog.length;
    assert.equal(
      (
        await singleSend("/auth/v1/oidc/authorize?client_id=daydream-native", {
          cookie: "RauthySession=keep",
        })
      ).status,
      404,
    );
    assert.equal(
      (
        await singleSend("/auth/v1/oidc/authorize?client_id=daydream-native", {
          "x-daydream-route": "auth",
        })
      ).status,
      404,
    );
    assert.equal(authLog.length, before);

    await singleSend("/auth/v1/oidc/authorize?client_id=daydream-native", {
      "x-gateway-route": "auth",
      cookie: "RauthySession=keep; RauthyCsrf=csrf",
    });
    assert.equal(authLog.at(-1).url, "/auth/v1/oidc/authorize?client_id=daydream-native");
    assert.equal(authLog.at(-1).headers.cookie, "RauthySession=keep; RauthyCsrf=csrf");
    assert(!("x-gateway-route" in authLog.at(-1).headers));

    for (const cookie of [
      "__Host-dh_session=secret; RauthySession=keep",
      "__Host-dh_oidc_tx=tx; RauthySession=keep",
      "__Secure-dh_session=secret; RauthySession=keep",
      "dh_session=secret; RauthySession=keep",
      "RauthySession=keep; i_like_gitea=forge",
      "RauthySession=keep; _csrf=csrf",
      "RauthySession=keep; _flash=flash",
      "RauthySession=keep; lang=zh-CN",
      "RauthySession=keep; session=forge-session",
      "RauthySession=keep; persistent=1",
      "RauthySession=keep; gitea_theme=dark",
      "RauthySession=keep; forgejo_theme=light",
      [
        "__Host-dh_session=s",
        "__Host-dh_oidc_tx=t",
        "__Host-dh_1=a",
        "__Host-dh_2=b",
        "__Host-dh_3=c",
        "__Host-dh_4=d",
        "__Host-dh_5=e",
        "RauthySession=keep",
        "i_like_gitea=forge",
        "_csrf=csrf",
        "_flash=flash",
        "lang=zh-CN",
      ].join("; "),
    ]) {
      before = authLog.length;
      const rejected = await singleSend("/api/v1/health", {
        "x-gateway-route": "auth",
        cookie,
      });
      assert.equal(rejected.status, 404, cookie);
      assert.equal(authLog.length, before, cookie);
    }

    const gitCookies = [
      "_csrf=csrf",
      "lang=zh-CN",
      "i_like_gitea=forge",
      "session=forge-session",
      "persistent=1",
      "forgejo_theme=light",
      "_flash=flash",
      "gitea_theme=dark",
    ].join("; ");
    const gitResponse = await singleSend("/alice/app.git/info/refs?service=git-upload-pack", {
      "x-gateway-route": "git",
      "x-internal-proxy-secret": internal,
      "x-forwarded-for": "bad",
      "x-forwarded-host": "evil.invalid",
      forwarded: marker,
      via: marker,
      cookie: gitCookies,
    });
    assert.equal(gitResponse.status, 403);
    assert.equal(gitLog.length, 1);
    h = gitLog.at(-1).headers;
    assert.equal(gitLog.at(-1).url, "/alice/app.git/info/refs?service=git-upload-pack");
    assert.equal(h.cookie, gitCookies);
    assert.equal(h.host, `${local}:${singlePort}`);
    assert.equal(h["x-forwarded-for"], local);
    assert.equal(h["x-forwarded-host"], local);
    assert(!("forwarded" in h) && !("via" in h));
    assert(!("x-gateway-route" in h));
    assert(!("x-internal-proxy-secret" in h));

    before = gitLog.length;
    await singleSend("/alice/app.git/HEAD", { "x-gateway-route": "git" });
    assert.equal(gitLog.length, before + 1);
    assert.equal(gitLog.at(-1).url, "/alice/app.git/HEAD");
    assert.equal(gitLog.at(-1).headers.cookie, undefined);

    before = gitLog.length;
    const mixedGit = await singleSend("/alice/app.git/info/refs", {
      "x-gateway-route": "git",
      cookie: [
        "i_like_gitea=forge",
        "_csrf=csrf",
        "__Host-dh_1=a",
        "__Host-dh_2=b",
        "__Host-dh_3=c",
        "__Host-dh_4=d",
        "__Host-dh_5=e",
        "RauthySession=keep",
        "_flash=flash",
        "lang=zh-CN",
        "session=forge-session",
        "persistent=1",
        "gitea_theme=dark",
        "unknown_cookie=value",
      ].join("; "),
    });
    assert.equal(mixedGit.status, 403);
    assert.equal(gitLog.length, before + 1);
    assert.equal(
      gitLog.at(-1).headers.cookie,
      "i_like_gitea=forge; _csrf=csrf; _flash=flash; lang=zh-CN; session=forge-session; persistent=1; gitea_theme=dark",
    );

    before = gitLog.length;
    const strippedGit = await singleSend("/alice/app.git/HEAD", {
      "x-gateway-route": "git",
      cookie:
        "__Host-dh_session=secret; __Host-dh_extra=x; __Host-dh_1=a; __Host-dh_2=b; " +
        "__Host-dh_3=c; __Host-dh_4=d; RauthySession=keep; rauthy_session=legacy",
    });
    assert.equal(strippedGit.status, 403);
    assert.equal(gitLog.length, before + 1);
    assert.equal(gitLog.at(-1).url, "/alice/app.git/HEAD");
    assert.equal(gitLog.at(-1).headers.cookie, undefined);

    await singleSend("/api/actions/runner/register", {});
    assert.equal(gitLog.at(-1).url, "/api/actions/runner/register");
    assert.equal(gitLog.at(-1).headers.cookie, undefined);
    await singleSend("/api/actions/.well-known/openid-configuration", {});
    assert.equal(gitLog.at(-1).url, "/api/actions/.well-known/openid-configuration");

    before = gitLog.length;
    assert.equal(
      (await singleSend("/api/actions/runner/register", { "x-gateway-route": "unknown" })).status,
      404,
    );
    assert.equal(gitLog.length, before);
    await singleSend("/api/actions/runner/register", { "x-daydream-route": "platform" });
    assert.equal(gitLog.length, before + 1);
    assert.equal(gitLog.at(-1).url, "/api/actions/runner/register");
    assert(!("x-daydream-route" in gitLog.at(-1).headers));

    const platformCount = platformLog.length;
    await singleSend("/auth/v1/oidc/authorize", { "x-gateway-route": "platform" });
    assert.equal(platformLog.length, platformCount + 1);
    assert.equal(platformLog.at(-1).url, "/auth/v1/oidc/authorize");

    await singleSend("/api/v1/chat/ws", {
      "x-gateway-route": "platform",
      connection: "Upgrade",
      upgrade: "websocket",
    });
    assert.equal(platformLog.at(-1).headers.connection, "upgrade");
    assert.equal(platformLog.at(-1).headers.upgrade, "websocket");

    for (const headers of [
      {},
      { "x-gateway-route": "unknown" },
      { "x-gateway-route": "Platform" },
      { "x-gateway-route": "platform, auth" },
      { "x-daydream-route": "platform" },
    ]) {
      const blocked = await singleSend("/api/v1/health", headers);
      assert.equal(blocked.status, 404, JSON.stringify(headers));
    }
    assert.equal((await singleSend("/", {})).status, 404);

    let counts = [platformLog.length, authLog.length, gitLog.length];
    const duplicate = await singleSend("/api/v1/health", {
      "x-gateway-route": ["platform", "git"],
    });
    const delta = [
      platformLog.length - counts[0],
      authLog.length - counts[1],
      gitLog.length - counts[2],
    ];
    assert(delta.every((n) => n === 0 || n === 1));
    assert(delta.reduce((a, b) => a + b, 0) <= 1);
    assert.equal(gitLog.length, counts[2]);
    assert([403, 404].includes(duplicate.status));

    counts = [platformLog.length, authLog.length, gitLog.length];
    const duplicateUnknown = await singleSend("/api/v1/health", {
      "x-gateway-route": ["unknown", "platform"],
    });
    assert.equal(duplicateUnknown.status, 404);
    assert.deepEqual([platformLog.length, authLog.length, gitLog.length], counts);
    assert.equal(
      (
        await singleSend("/api/v1/internal/catalog/provenance-drafts", {
          "x-gateway-route": "platform",
        })
      ).status,
      404,
    );
    assert.equal(
      (await singleSend("/internal/pre-receive", { "x-gateway-route": "platform" })).status,
      404,
    );
    assert.equal(
      (
        await singleSend("/.well-known/daydream-native-oidc/callback", {
          "x-gateway-route": "platform",
        })
      ).status,
      404,
    );
    assert.equal(
      (await singleSend("/_share-target", { "x-gateway-route": "platform" }, "POST", "")).status,
      405,
    );
    assert.equal(
      (
        await singleSend(
          "/api/v1/files/upload",
          { "x-gateway-route": "platform" },
          "POST",
          Buffer.alloc(1088 * 1024 + 1),
        )
      ).status,
      413,
    );
    assert.equal(
      (
        await singleSend(
          "/api/v1/files/upload",
          { "x-gateway-route": "platform" },
          "POST",
          Buffer.alloc(1088 * 1024),
        )
      ).status,
      403,
    );
    for (const [path, size] of [
      ["/api/v1/chat/media/upload", 11],
      ["/api/v1/catalog/packages/quarantine-upload", 16],
    ]) {
      assert.equal(
        (
          await singleSend(
            path,
            { "x-gateway-route": "platform" },
            "POST",
            Buffer.alloc(size * 1048576),
          )
        ).status,
        403,
      );
      assert.equal(
        (
          await singleSend(
            path,
            { "x-gateway-route": "platform" },
            "POST",
            Buffer.alloc(size * 1048576 + 1),
          )
        ).status,
        413,
      );
    }
    for (const value of [platformLog, authLog, gitLog])
      assert(
        value.every((entry) => {
          const serialized = JSON.stringify(entry);
          return !serialized.includes(marker);
        }),
      );
    // Same-port allow, forged port 421, and malformed port 400 on default single-origin template
    assert.equal(
      (
        await sendRawHost(singlePort, "/api/v1/port-probe", `127.0.0.1:${singlePort}`, {
          "X-Gateway-Route": "platform",
        })
      ).status,
      200,
    );
    assert.equal(
      (
        await sendRawHost(singlePort, "/api/v1/port-probe", `hotel.example.test:${singlePort}`, {
          "X-Gateway-Route": "platform",
        })
      ).status,
      200,
    );
    for (const forged of [
      "hotel.example.test",
      "127.0.0.1",
      "hotel.example.test:80",
      "hotel.example.test:443",
      "hotel.example.test:65534",
      "127.0.0.1:65534",
    ]) {
      assert.equal(
        (
          await sendRawHost(singlePort, "/api/v1/port-probe", forged, {
            "X-Gateway-Route": "platform",
          })
        ).status,
        421,
        forged,
      );
    }
    for (const malformed of [
      "hotel.example.test:0",
      "hotel.example.test:0443",
      "hotel.example.test:65536",
      "hotel.example.test:99999",
      "hotel.example.test:abc",
      "hotel.example.test:",
      "127.0.0.1:0",
      "127.0.0.1:99999",
    ]) {
      assert.equal(
        (
          await sendRawHost(singlePort, "/api/v1/port-probe", malformed, {
            "X-Gateway-Route": "platform",
          })
        ).status,
        400,
        malformed,
      );
    }
    // Mapped external port (container mapping :8443 -> nginx :mappedSinglePort) on single-origin template
    const mappedSinglePort = await freePort();
    assert.notEqual(mappedSinglePort, 8443);
    const mappedSingleEnv = { ...singleEnv, PUBLIC_PORT: "8443" };
    const mappedSingleOptions = { testPort: String(mappedSinglePort) };
    const mappedSingleSite = render(mappedSingleEnv, mappedSingleOptions);
    verifySite(mappedSingleSite, mappedSingleEnv, mappedSingleOptions);
    assert.match(mappedSingleSite, /set \$daydream_allowed_port 8443;/);
    await withLiveNginx(mappedSingleSite, mappedSinglePort, async () => {
      // Single-origin auth static + OIDC discovery/JWKS burst (60 concurrent) must succeed with 200.
      const singleStaticPaths = [
        (i) => `/auth/v1/_app/immutable/chunks/s-${i}.js`,
        (i) => `/auth/v1/assets/miantsuki/gate/s-${i}.mjs`,
        (i) => `/auth/v1/static/probe-${i}.js`,
        (i) => `/auth/v1/theme/s-${i}.css`,
        (i) => `/auth/v1/.well-known/openid-configuration?i=${i}`,
        (i) => `/auth/v1/oidc/certs?i=${i}`,
      ];
      const singleStaticBurst = [];
      for (let wave = 0; wave < 2; wave++) {
        singleStaticBurst.push(
          ...(await Promise.all(
            Array.from({ length: 30 }, (_, j) => {
              const i = wave * 30 + j;
              return sendTo(mappedSinglePort, singleStaticPaths[i % singleStaticPaths.length](i), {
                host: "hotel.example.test:8443",
                "x-gateway-route": "auth",
              });
            }),
          )),
        );
      }
      assert.equal(
        singleStaticBurst.filter((r) => r.status === 200).length,
        60,
        `expected 60x 200 on single-origin auth static/metadata burst, got ${singleStaticBurst.map((r) => r.status).join(",")}`,
      );
      for (const [denyMethod, denyPath] of [
        ["POST", "/auth/v1/assets/miantsuki/gate/test.mjs"],
        ["POST", "/auth/v1/static/spow-worker.js"],
        ["POST", "/auth/v1/.well-known/openid-configuration"],
        ["POST", "/auth/v1/oidc/certs"],
        ["GET", "/auth/v1/oidc/introspect"],
      ]) {
        assert.equal(
          (
            await sendTo(
              mappedSinglePort,
              denyPath,
              { host: "hotel.example.test:8443", "x-gateway-route": "auth" },
              denyMethod,
              denyMethod === "POST" ? "" : undefined,
            )
          ).status,
          403,
          `single-origin ${denyMethod} ${denyPath}`,
        );
      }
      // Single-origin nested /auth/v1/users/{sub}, /auth/v1/users, and /auth/v1/oidc/introspect
      // enforce x-gateway-route=auth.
      for (const gatedPath of [
        "/auth/v1/users/user-123",
        "/auth/v1/users",
        "/auth/v1/oidc/certs",
        "/auth/v1/.well-known/openid-configuration",
      ]) {
        assert.equal(
          (
            await sendTo(mappedSinglePort, gatedPath, {
              host: "hotel.example.test:8443",
            })
          ).status,
          404,
          `expected 404 without x-gateway-route on ${gatedPath}`,
        );
      }
      const singleAdminBurst = [];
      for (let wave = 0; wave < 10; wave++) {
        const batch = await Promise.all(
          Array.from({ length: 30 }, (_, j) => {
            const idx = wave * 30 + j;
            if (idx % 6 === 0) {
              return sendTo(
                mappedSinglePort,
                `/auth/v1/sessions/user-sub-${idx}`,
                {
                  host: "hotel.example.test:8443",
                  "x-gateway-route": "auth",
                  authorization: "API-Key test-token",
                },
                "DELETE",
              );
            }
            if (idx % 6 === 1 || idx % 6 === 2) {
              return sendTo(
                mappedSinglePort,
                "/auth/v1/users/user-123",
                {
                  host: "hotel.example.test:8443",
                  "x-gateway-route": "auth",
                  authorization: "API-Key test-token",
                  "content-type": "application/json",
                },
                idx % 6 === 2 ? "PUT" : "GET",
                idx % 6 === 2 ? '{"enabled":false}' : undefined,
              );
            }
            if (idx % 6 === 3) {
              return sendTo(
                mappedSinglePort,
                `/auth/v1/users?i=${idx}`,
                {
                  host: "hotel.example.test:8443",
                  "x-gateway-route": "auth",
                  authorization: "API-Key test-token",
                  "content-type": "application/json",
                },
                "POST",
                '{"email":"u@example.test"}',
              );
            }
            if (idx % 6 === 4) {
              return sendTo(
                mappedSinglePort,
                `/auth/v1/oidc/introspect?i=${idx}`,
                {
                  host: "hotel.example.test:8443",
                  "x-gateway-route": "auth",
                  authorization: "Basic ZGF5ZHJlYW0td2ViOnNlY3JldA==",
                  "content-type": "application/x-www-form-urlencoded",
                },
                "POST",
                "token=abc",
              );
            }
            return sendTo(
              mappedSinglePort,
              `/auth/v1/sessions?session_state=Auth&page=${idx}`,
              {
                host: "hotel.example.test:8443",
                "x-gateway-route": "auth",
                authorization: "API-Key test-token",
              },
              "GET",
            );
          }),
        );
        singleAdminBurst.push(...batch);
      }
      assert.equal(
        singleAdminBurst.filter((r) => r.status === 200).length,
        300,
        `expected 300x 200 on single-origin auth admin mixed burst, got ${singleAdminBurst
          .filter((r) => r.status !== 200)
          .map((r) => r.status)
          .join(",")}`,
      );
      for (const r of singleAdminBurst) {
        assert.equal(r.headers["content-security-policy"], undefined);
        assert.equal(r.headers["referrer-policy"], "strict-origin-when-cross-origin");
      }
      // Unauthenticated bursts on single-origin admin routes trip strict 429 fallback.
      const singleUnauthAdmin = [];
      for (let wave = 0; wave < 2; wave++) {
        singleUnauthAdmin.push(
          ...(await Promise.all(
            Array.from({ length: 20 }, (_, j) => {
              const i = wave * 20 + j;
              return sendTo(
                mappedSinglePort,
                `/auth/v1/oidc/introspect?unauth=${i}`,
                {
                  host: "hotel.example.test:8443",
                  "x-gateway-route": "auth",
                  "content-type": "application/x-www-form-urlencoded",
                },
                "POST",
                "token=abc",
              );
            }),
          )),
        );
      }
      assert(
        singleUnauthAdmin.some((r) => r.status === 429),
        `expected 429 on unauthenticated single-origin introspect, got ${singleUnauthAdmin.map((r) => r.status).join(",")}`,
      );
      for (const sensitive of [
        { path: "/auth/v1/users/register", method: "POST", body: "{}" },
        { path: "/auth/v1/users/request_reset", method: "POST", body: "{}" },
        { path: "/auth/v1/users/user-123/password_reset", method: "POST", body: "{}" },
        { path: "/auth/v1/oidc/authorize?probe=burst", method: "GET", body: undefined },
      ]) {
        const sensitiveBurst = [];
        for (let i = 0; i < 36; i++) {
          const sep = sensitive.path.includes("?") ? "&" : "?";
          sensitiveBurst.push(
            await sendTo(
              mappedSinglePort,
              `${sensitive.path}${sep}i=${i}`,
              {
                host: "hotel.example.test:8443",
                "x-gateway-route": "auth",
                "content-type": "application/json",
              },
              sensitive.method,
              sensitive.body,
            ),
          );
        }
        assert(
          sensitiveBurst.every((r) => r.status === 200 || r.status === 429),
          `unexpected status on single-origin ${sensitive.path}: ${sensitiveBurst.map((r) => r.status).join(",")}`,
        );
        assert(
          sensitiveBurst.some((r) => r.status === 429),
          `expected 429 on single-origin ${sensitive.path}, got ${sensitiveBurst.map((r) => r.status).join(",")}`,
        );
      }
      assert.equal(
        (
          await sendTo(mappedSinglePort, "/auth/v1/users/user-123", {
            host: "hotel.example.test:8443",
            "x-gateway-route": "auth",
            authorization: "API-Key test-token",
          })
        ).status,
        200,
      );
      // Single-origin body limits: Forgejo /api/v1/repos/... and Git Smart HTTP allow >256KB up to 16M;
      // Platform /api/ stays 256k; location / is capped at 1m (no 64m exposure).
      assert.equal(
        (
          await sendTo(
            mappedSinglePort,
            "/api/v1/repos/alice/demo/contents",
            { host: "hotel.example.test:8443", "x-gateway-route": "git" },
            "POST",
            Buffer.alloc(512 * 1024),
          )
        ).status,
        200,
      );
      assert.equal(
        (
          await sendTo(
            mappedSinglePort,
            "/api/v1/repos/alice/demo/contents",
            { host: "hotel.example.test:8443", "x-gateway-route": "git" },
            "POST",
            Buffer.alloc(16 * 1048576 + 1),
          )
        ).status,
        413,
      );
      assert.equal(
        (
          await sendTo(
            mappedSinglePort,
            "/api/v1/repos/alice/demo/contents",
            { host: "hotel.example.test:8443", "x-gateway-route": "platform" },
            "POST",
            Buffer.alloc(1024),
          )
        ).status,
        404,
      );
      const platformPost = await sendTo(
        mappedSinglePort,
        "/api/v1/port-probe",
        {
          host: "hotel.example.test:8443",
          "x-gateway-route": "platform",
          "content-type": "application/json",
        },
        "POST",
        '{"probe":"ok"}',
      );
      assert.equal(platformPost.status, 200);
      assert.equal(platformLog.at(-1).body, '{"probe":"ok"}');
      assert.equal(
        (
          await sendTo(
            mappedSinglePort,
            "/api/v1/port-probe",
            { host: "hotel.example.test:8443", "x-gateway-route": "platform" },
            "POST",
            Buffer.alloc(256 * 1024 + 1),
          )
        ).status,
        413,
      );
      assert.equal(
        (
          await sendTo(
            mappedSinglePort,
            "/alice/app.git/git-receive-pack",
            { host: "hotel.example.test:8443", "x-gateway-route": "git" },
            "POST",
            Buffer.alloc(2 * 1048576),
          )
        ).status,
        200,
      );
      assert.equal(
        (
          await sendTo(
            mappedSinglePort,
            "/alice/app.git/git-receive-pack",
            { host: "hotel.example.test:8443", "x-gateway-route": "git" },
            "POST",
            Buffer.alloc(16 * 1048576 + 1),
          )
        ).status,
        413,
      );
      assert.equal(
        (
          await sendTo(
            mappedSinglePort,
            "/alice/app.git/git-receive-pack",
            { host: "hotel.example.test:8443", "x-gateway-route": "platform" },
            "POST",
            Buffer.alloc(1024),
          )
        ).status,
        404,
      );
      assert.equal(
        (
          await sendTo(
            mappedSinglePort,
            "/some-page",
            { host: "hotel.example.test:8443", "x-gateway-route": "platform" },
            "POST",
            Buffer.alloc(1048576 + 1),
          )
        ).status,
        413,
      );
      assert.equal(
        (
          await sendTo(
            mappedSinglePort,
            "/api/actions/runner/upload",
            { host: "hotel.example.test:8443" },
            "POST",
            Buffer.alloc(512 * 1024),
          )
        ).status,
        403,
      );
      // Single-origin /_daydream/forgejo/login clears Via/X-Forwarded-Host, injects X-WEBAUTH-USER,
      // and rate-limits bursts with 429 BEFORE invoking /_internal/forgejo/window-auth.
      const singleForgeLoginOk = await sendTo(mappedSinglePort, "/_daydream/forgejo/login", {
        host: "hotel.example.test:8443",
        "x-gateway-route": "git",
        via: marker,
        forwarded: marker,
        "x-forwarded-host": "evil.invalid",
        "x-webauth-user": "spoofed",
        "x-forgejo-login-ticket": "valid-ticket",
      });
      assert.equal(singleForgeLoginOk.status, 200);
      assert.deepEqual(JSON.parse(singleForgeLoginOk.body), { user: "alice" });
      assert.equal(gitLog.at(-1).headers.via, undefined);
      assert.equal(gitLog.at(-1).headers.forwarded, undefined);
      assert.equal(gitLog.at(-1).headers["x-forwarded-host"], "hotel.example.test");
      assert.equal(gitLog.at(-1).headers["x-webauth-user"], "alice");
      const singleAuthBeforeBurst = platformLog.filter(
        (e) => e.url === "/internal/forgejo/window-auth",
      ).length;
      const singleForgeBurst = await Promise.all(
        Array.from({ length: 24 }, (_, i) =>
          sendTo(mappedSinglePort, `/_daydream/forgejo/login?i=${i}`, {
            host: "hotel.example.test:8443",
            "x-gateway-route": "git",
            "x-forgejo-login-ticket": "invalid-ticket",
          }),
        ),
      );
      const singleForge429 = singleForgeBurst.filter((r) => r.status === 429).length;
      const singleForgePassed = singleForgeBurst.filter((r) => r.status === 401).length;
      assert(
        singleForge429 > 0,
        `expected 429 on single-origin /_daydream/forgejo/login burst, got ${singleForgeBurst.map((r) => r.status).join(",")}`,
      );
      assert.equal(singleForge429 + singleForgePassed, 24);
      assert.equal(
        platformLog.filter((e) => e.url === "/internal/forgejo/window-auth").length -
          singleAuthBeforeBurst,
        singleForgePassed,
      );
      assert.equal(
        (
          await sendRawHost(mappedSinglePort, "/api/v1/port-probe", "hotel.example.test:8443", {
            "X-Gateway-Route": "platform",
          })
        ).status,
        200,
      );
      assert.equal(
        (
          await sendRawHost(mappedSinglePort, "/api/v1/port-probe", "hotel.example.test:8443", {
            "X-Gateway-Route": "auth",
          })
        ).status,
        200,
      );
      assert.equal(authLog.at(-1).headers.host, "hotel.example.test:8443");
      for (const rejected of [
        "hotel.example.test",
        "hotel.example.test:80",
        "hotel.example.test:443",
        `hotel.example.test:${mappedSinglePort}`,
        "hotel.example.test:65534",
      ])
        assert.equal(
          (
            await sendRawHost(mappedSinglePort, "/api/v1/port-probe", rejected, {
              "X-Gateway-Route": "platform",
            })
          ).status,
          421,
          rejected,
        );
      for (const bad of [
        "hotel.example.test:0",
        "hotel.example.test:99999",
        "hotel.example.test:abc",
      ])
        assert.equal(
          (
            await sendRawHost(mappedSinglePort, "/api/v1/port-probe", bad, {
              "X-Gateway-Route": "platform",
            })
          ).status,
          400,
          bad,
        );
    });
    // Upstream TLS termination (external https://hotel.example.test / :443 -> nginx :mappedTlsPort)
    const mappedTlsPort = await freePort();
    assert.notEqual(mappedTlsPort, 443);
    const mappedTlsEnv = { ...singleEnv, PUBLIC_PORT: "443" };
    const mappedTlsOptions = { testPort: String(mappedTlsPort) };
    const mappedTlsSite = render(mappedTlsEnv, mappedTlsOptions);
    verifySite(mappedTlsSite, mappedTlsEnv, mappedTlsOptions);
    assert.match(mappedTlsSite, /set \$daydream_allowed_port 443;/);
    await withLiveNginx(mappedTlsSite, mappedTlsPort, async () => {
      assert.equal(
        (
          await sendRawHost(mappedTlsPort, "/api/v1/port-probe", "hotel.example.test", {
            "X-Gateway-Route": "platform",
          })
        ).status,
        200,
      );
      assert.equal(
        (
          await sendRawHost(mappedTlsPort, "/api/v1/port-probe", "hotel.example.test:443", {
            "X-Gateway-Route": "platform",
          })
        ).status,
        200,
      );
      for (const rejected of [
        "hotel.example.test:80",
        `hotel.example.test:${mappedTlsPort}`,
        "hotel.example.test:65534",
      ])
        assert.equal(
          (
            await sendRawHost(mappedTlsPort, "/api/v1/port-probe", rejected, {
              "X-Gateway-Route": "platform",
            })
          ).status,
          421,
          rejected,
        );
      for (const bad of [
        "hotel.example.test:0",
        "hotel.example.test:99999",
        "hotel.example.test:abc",
      ])
        assert.equal(
          (
            await sendRawHost(mappedTlsPort, "/api/v1/port-probe", bad, {
              "X-Gateway-Route": "platform",
            })
          ).status,
          400,
          bad,
        );
    });
    console.log(
      "Single-origin routing, header-only auth, cookie isolation, upload limits and mapped external ports passed",
    );
  } finally {
    if (singleChild) {
      nginxAt(singleWork, "-s", "stop");
      if (singleChild.exitCode === null)
        await Promise.race([once(singleChild, "exit"), new Promise((r) => setTimeout(r, 2000))]);
      if (singleChild.exitCode === null) singleChild.kill();
    }
    platformServer?.close();
    authServer?.close();
    gitServer?.close();
    rmSync(singleWork, { recursive: true, force: true });
  }

  // Verify password-guard.mjs keep-alive reuse, cached static GET/HEAD, and >2 MiB HTML single-502 guard.
  let guardUpstream;
  let guardServer;
  try {
    const upstreamSockets = new Set();
    guardUpstream = createServer((req, res) => {
      upstreamSockets.add(req.socket);
      if (req.url === "/auth/v1/huge") {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        const chunk = Buffer.alloc(600 * 1024, "a");
        for (let i = 0; i < 5; i++) res.write(chunk);
        res.end();
        return;
      }
      if (req.url === "/auth/v1/slow") {
        // Intentionally never respond so password-guard upstream timeout fires 504.
        return;
      }
      if (req.url === "/auth/v1/ping") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"ok":true}');
        return;
      }
      res.writeHead(404);
      res.end();
    });
    guardUpstream.listen(0, local);
    await once(guardUpstream, "listening");
    const guardTarget = `http://127.0.0.1:${guardUpstream.address().port}`;
    guardServer = guard(guardTarget, { timeoutMs: 200 });
    guardServer.listen(0, local);
    await once(guardServer, "listening");
    const guardPort = guardServer.address().port;
    const assetGet = await sendTo(guardPort, "/auth/v1/assets/miantsuki/entry.css", {});
    assert.equal(assetGet.status, 200);
    assert(assetGet.body.length > 0);
    assert.equal(Number(assetGet.headers["content-length"]), Buffer.byteLength(assetGet.body));
    const assetHead = await sendTo(guardPort, "/auth/v1/assets/miantsuki/entry.css", {}, "HEAD");
    assert.equal(assetHead.status, 200);
    assert.equal(assetHead.body, "");
    for (let i = 0; i < 5; i++) {
      const ping = await sendTo(guardPort, "/auth/v1/ping", {});
      assert.equal(ping.status, 200);
    }
    assert.equal(
      upstreamSockets.size,
      1,
      `expected keep-alive socket reuse (1), observed ${upstreamSockets.size}`,
    );
    const huge = await sendTo(guardPort, "/auth/v1/huge", { accept: "text/html" });
    assert.equal(huge.status, 502);
    const slow = await sendTo(guardPort, "/auth/v1/slow", {});
    assert.equal(slow.status, 504);
    // Process stays alive and serves subsequent requests cleanly after >2 MiB abort and 504 timeout.
    assert.equal((await sendTo(guardPort, "/auth/v1/ping", {})).status, 200);
    console.log(
      "Password guard keep-alive, cached static GET/HEAD, >2 MiB HTML 502 and upstream 504 timeout passed",
    );
  } finally {
    guardServer?.closeAllConnections?.();
    guardServer?.close();
    guardUpstream?.closeAllConnections?.();
    guardUpstream?.close();
  }
} finally {
  api.close();
  rmSync(work, { recursive: true, force: true });
}
