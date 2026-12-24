// Integration test of both real Rust services. The hotel and OIDC endpoints
// are local fixtures. The TLS client trusts only the temporary test credential.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { connect } from "node:tls";
import { syntheticPolicy, syntheticReceipt } from "./verify-legal.mjs";

const work = mkdtempSync(join(tmpdir(), "hotel-identity-"));
const children = [];
const ip = "127.0.0.1";
const serverName = "login.example.test";
const origin = `https://${serverName}:16090`;
const instance = randomUUID();
const secret = () => randomBytes(32).toString("base64url");
const key = secret();
const cert = join(work, "test.crt");
const pem = join(work, "test.key");
let revision = 1;
const fixture = createServer((req, res) => {
  if (req.url === "/ready") {
    res.setHeader("Content-Type", "application/json");
    res.end(
      JSON.stringify({
        id: instance,
        legal: syntheticPolicy,
        modes: ["internal", "external"],
        loginRevision: revision,
      }),
    );
  } else if (req.url.startsWith("/auth/v1/oidc/authorize?")) {
    assert.equal(req.headers.host, `${serverName}:16090`);
    assert.equal(req.headers["x-identity-key"], undefined);
    assert.equal(req.headers["x-identity-handle"], undefined);
    assert.equal(req.headers["x-daydream"], undefined);
    assert.equal(req.headers.cookie, undefined);
    res.setHeader("Set-Cookie", "idp=private; Path=/; Secure; HttpOnly");
    res.end("sign in");
  } else if (req.url === "/auth/v1/session") {
    assert.equal(req.headers.cookie, "idp=private");
    res.end("authenticated jar");
  } else {
    res.writeHead(404);
    res.end();
  }
});
async function start(name, extra) {
  const exe = join(process.argv[2], name + (process.platform === "win32" ? ".exe" : ""));
  const proc = spawn(exe, [], {
    stdio: ["ignore", "pipe", "inherit"],
    windowsHide: true,
    env: {
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      TEMP: work,
      HOME: work,
      HOTEL_BIND: `${ip}:0`,
      ...extra,
    },
  });
  children.push(proc);
  return new Promise((resolve, reject) => {
    proc.on("error", reject);
    proc.on("exit", () => reject(Error(`startup failed ${name}`)));
    proc.stdout.on("data", (block) => {
      const port = block.toString().match(/listening on 127\.0\.0\.1:(\d+)/);
      if (port) resolve(`http://${ip}:${port[1]}`);
    });
  });
}
const headers = { "x-daydream": "4", origin };
const protocol = "ddh-identity-tls-v1";
let endpoint;
let gate;
async function begin(mode = "internal") {
  const h = { ...headers, "x-loopback-port": "34978" };
  if (mode === "internal") h["x-identity-transport"] = "tunnel";
  const before = Date.now();
  const r = await fetch(`${endpoint}/client/login?mode=${mode}`, {
    method: "POST",
    headers: h,
    body: JSON.stringify({ legal: syntheticReceipt }),
  });
  assert.equal(r.status, 200);
  const cookie = r.headers.get("set-cookie").split(";")[0];
  const data = await r.json();
  assert.equal(data.nativeIdentityTransport, mode === "internal" ? "tunnel" : undefined);
  assert(
    typeof data.ticketExpiresAt === "number" &&
      data.ticketExpiresAt - before >= 150_000 &&
      data.ticketExpiresAt - before <= 185_000,
    `expected ~180s ticketExpiresAt, got ${data.ticketExpiresAt}`,
  );
  assert(
    typeof data.loginExpiresAt === "number" &&
      data.loginExpiresAt - before >= 270_000 &&
      data.loginExpiresAt - before <= 305_000,
    `expected ~300s loginExpiresAt, got ${data.loginExpiresAt}`,
  );
  return { cookie, path: new URL(data.authorize).pathname, state: data.nativeState };
}
function upgrade(account) {
  return new Promise((resolve, reject) => {
    const req = request(`${endpoint}/client/identity-tunnel`, {
      headers: { ...headers, cookie: account.cookie, connection: "upgrade", upgrade: protocol },
      agent: false,
    });
    req.on("error", reject);
    req.on("response", (r) => {
      r.resume();
      resolve(r.statusCode);
    });
    req.on("upgrade", (r, socket, head) => {
      assert.equal(r.headers.upgrade, protocol);
      assert.equal(head.length, 0);
      resolve(socket);
    });
    req.end();
  });
}
async function inside(account, path, cookie) {
  const raw = await upgrade(account);
  assert.equal(typeof raw, "object");
  const tls = connect({
    socket: raw,
    servername: serverName,
    ca: readFileSync(cert),
    rejectUnauthorized: true,
  });
  await once(tls, "secureConnect");
  assert(tls.authorized);
  const body = [];
  tls.on("data", (chunk) => body.push(chunk));
  tls.write(
    [
      `GET ${path} HTTP/1.1`,
      `Host: ${serverName}:16090`,
      "Connection: close",
      ...(cookie ? [`Cookie: ${cookie}`] : []),
      "",
      "",
    ].join("\r\n"),
  );
  await once(tls, "end");
  tls.destroy();
  const response = Buffer.concat(body).toString();
  return {
    status: Number(response.split(" ")[1]),
    text: response,
    redirect: response.match(/\r\nlocation: ([^\r]+)/i)?.[1],
    jar: response.match(/\r\nset-cookie: ([^;\r]+)/i)?.[1],
  };
}
async function main() {
  execFileSync(
    process.env.OPENSSL || "openssl",
    [
      "req",
      "-new",
      "-x509",
      "-nodes",
      "-newkey",
      "rsa:2048",
      "-days",
      "1",
      "-subj",
      `/CN=${serverName}`,
      "-addext",
      `subjectAltName=DNS:${serverName}`,
      "-keyout",
      pem,
      "-out",
      cert,
    ],
    { stdio: "ignore", windowsHide: true },
  );
  fixture.listen(0, ip);
  await once(fixture, "listening");
  const upstream = `http://${ip}:${fixture.address().port}`;
  gate = await start("identity", {
    IDENTITY_UI: "provider",
    IDENTITY_UPSTREAM: upstream,
    IDENTITY_ORIGIN: origin,
    IDENTITY_KEY_TRAVELER: key,
    IDENTITY_TLS_CHAIN: cert,
    IDENTITY_TLS_KEY: pem,
  });
  endpoint = await start("traveler", {
    PUBLIC_ORIGIN: origin,
    HOTEL_ID: instance,
    HOTEL_ENTRY: upstream,
    CLIENT_KEY: secret(),
    IDENTITY_GATEWAY: gate,
    IDENTITY_KEY: key,
    OIDC_ISSUER: `${origin}/auth/v1/`,
    OIDC_AUTHORIZE: `${origin}/auth/v1/oidc/authorize`,
    OIDC_TOKEN: `${upstream}/token`,
    OIDC_JWKS: `${upstream}/jwks`,
    OIDC_NATIVE_CLIENT: "ddh-native",
    AUTH_METHODS: "internal,external",
    NATIVE_IDENTITY_TRANSPORT: "tunnel",
  });
  const infoJson = await (await fetch(`${endpoint}/client/info`)).json();
  assert.equal(infoJson.nativeIdentityTransport, "tunnel");
  assert.equal(infoJson.authenticated, false);
  assert.equal(infoJson.hasAccounts, false);
  assert.equal((await inside(await begin(), "/private/status")).status, 404);
  assert.equal(
    (
      await fetch(`${endpoint}/client/login?mode=internal`, {
        method: "POST",
        headers: { ...headers, "x-loopback-port": "34978" },
        body: JSON.stringify({ legal: syntheticReceipt }),
      })
    ).status,
    403,
  );
  const [a, b, external] = await Promise.all([begin(), begin(), begin("external")]);
  assert.equal(await upgrade({ cookie: "" }), 401);
  assert.equal(await upgrade(external), 401);
  const publicRead = (path) =>
    new Promise((resolve, reject) => {
      const q = request(gate + path, { headers: { host: `${serverName}:16090` } }, (r) => {
        r.resume();
        resolve(r.statusCode);
      });
      q.on("error", reject);
      q.end();
    });
  assert.equal(await publicRead(a.path), 403);
  assert.equal((await inside(b, a.path)).status, 403);
  assert.equal((await inside(a, "/private/grant")).status, 404);
  assert.equal((await inside(a, external.path)).status, 403);
  const first = await inside(a, a.path);
  assert.equal(first.status, 303);
  assert(first.jar.startsWith("__Host-ddh-identity="));
  assert.equal((await inside(a, a.path)).status, 403);
  assert.equal((await inside(b, "/auth/v1/session", first.jar)).status, 403);
  const target = new URL(first.redirect);
  assert.equal(target.origin, origin);
  assert.equal(target.searchParams.get("state"), a.state);
  assert.equal(target.searchParams.get("code_challenge_method"), "S256");
  const page = await inside(a, target.pathname + target.search, first.jar);
  assert.equal(page.status, 200);
  assert(!page.text.includes("idp=private"));
  assert((await inside(a, "/auth/v1/session", first.jar)).text.includes("authenticated jar"));
  const live = await upgrade(a);
  const closed = once(live, "close");
  live.resume();
  assert.equal(
    (
      await fetch(`${endpoint}/client/logout`, {
        method: "POST",
        headers: { ...headers, cookie: a.cookie },
      })
    ).status,
    200,
  );
  await closed;
  assert.equal(await upgrade(a), 401);
  assert.equal((await inside(b, b.path)).status, 303);
  revision++;
  assert.equal(await upgrade(b), 403);
  assert.equal(await publicRead(external.path), 303);
  console.log(
    "Identity TLS: isolated tickets, TLS, cookie jars, no public fallback, cancellation and policy changes passed",
  );
}
const watchdog = setTimeout(() => {
  for (const p of children) p.kill();
  throw Error("identity checks timed out");
}, 35000);
try {
  await main();
} finally {
  clearTimeout(watchdog);
  fixture.closeAllConnections();
  fixture.close();
  for (const p of children) if (p.exitCode === null) p.kill();
  rmSync(work, { recursive: true, force: true });
}
