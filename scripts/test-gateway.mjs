import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
    log.push({ body, headers: req.headers, url: req.url });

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
    log.push({ body, headers: req.headers, url: req.url });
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
      cookie: rauthyCookies,
    });
    assert.equal(authResponse.status, 403);
    assert.match(authResponse.headers["cache-control"], /no-store/);
    h = authLog.at(-1).headers;
    assert.equal(authLog.at(-1).url, "/api/v1/health");
    assert.equal(h.host, `${local}:${singlePort}`);
    assert.equal(h["x-forwarded-for"], local);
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
      cookie: gitCookies,
    });
    assert.equal(gitResponse.status, 403);
    assert.equal(gitLog.length, 1);
    h = gitLog.at(-1).headers;
    assert.equal(gitLog.at(-1).url, "/alice/app.git/info/refs?service=git-upload-pack");
    assert.equal(h.cookie, gitCookies);
    assert.equal(h.host, `${local}:${singlePort}`);
    assert.equal(h["x-forwarded-for"], local);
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
    console.log(
      "Single-origin routing, header-only auth, cookie isolation and upload limits passed",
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
} finally {
  api.close();
  rmSync(work, { recursive: true, force: true });
}
