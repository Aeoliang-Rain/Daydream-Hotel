// Integration test of both real Rust services. The hotel and OIDC endpoints
// are local fixtures. The TLS client trusts only the temporary test credential.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { connect } from "node:tls";
import { nativeRoute, routeCertificate } from "./checks/native-route.mjs";
import { identityPeers } from "./checks/native-identity.mjs";
import { syntheticPolicy, syntheticReceipt } from "./verify-legal.mjs";

const work = mkdtempSync(join(tmpdir(), "hotel-identity-"));
const children = [];
const ip = "127.0.0.1";
const serverName = "login.example.test";
const origin = `https://${serverName}:16090`;
const instance = randomUUID();
const secret = () => randomBytes(32).toString("base64url");
const key = secret();
const { cert, pem } = routeCertificate(work, serverName);
const peers = identityPeers(origin, instance);
let ingress;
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
  } else if (ingress) {
    return peers.respond(req, res);
  } else if (req.url === "/auth/v1/oidc/session") {
    assert.equal(req.method, "POST");
    assert.equal(req.headers.cookie, undefined);
    res.setHeader("Set-Cookie", "idp=private; Path=/; Secure; HttpOnly");
    res.writeHead(201, { "content-type": "application/json" });
    res.end(JSON.stringify({ csrf_token: "session-private" }));
  } else if (req.url.startsWith("/auth/v1/oidc/authorize?")) {
    assert.equal(req.headers.host, `${serverName}:16090`);
    assert.equal(req.headers["x-identity-key"], undefined);
    assert.equal(req.headers["x-identity-handle"], undefined);
    assert.equal(req.headers["x-daydream"], undefined);
    assert.equal(req.headers.cookie, "idp=private");
    res.end("provider-private");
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
async function begin(mode = "internal", lane) {
  const h = { ...headers, "x-loopback-port": "34978" };
  if (mode === "internal") h["x-identity-transport"] = "tunnel";
  const before = Date.now();
  const options = {
    method: "POST",
    headers: h,
    body: JSON.stringify({ legal: syntheticReceipt }),
  };
  const path = "/client/login?mode=" + mode;
  const r = lane ? await ingress.send(path, options, lane) : await fetch(endpoint + path, options);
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
  return { cookie, path: new URL(data.authorize).pathname, state: data.nativeState, lane };
}
function upgrade(account) {
  if (account.lane) return ingress.send("/client/identity-tunnel", {
    headers: { ...headers, cookie: account.cookie, connection: "upgrade", upgrade: protocol },
  }, account.lane).then((r) => r instanceof Response ? r.status : r);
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
async function inside(account, path, cookie, form) {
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
  const payload = form ? JSON.stringify(form) : "";
  tls.write(
    [
      (form ? "POST " : "GET ") + path + " HTTP/1.1",
      `Host: ${serverName}:16090`,
      "Connection: close",
      ...(form ? ["Origin: " + origin, "X-Hotel-Identity: 1", "Content-Type: application/json",
        "Content-Length: " + Buffer.byteLength(payload)] : []),
      ...(cookie ? [`Cookie: ${cookie}`] : []),
      "",
      payload,
    ].join("\r\n"),
  );
  await once(tls, "end");
  tls.destroy();
  const response = Buffer.concat(body).toString();
  return {
    status: Number(response.split(" ")[1]),
    text: response,
    json: () => JSON.parse(response.slice(response.indexOf("\r\n\r\n") + 4)),
    redirect: response.match(/\r\nlocation: ([^\r]+)/i)?.[1],
    jar: response.match(/\r\nset-cookie: ([^;\r]+)/i)?.[1],
  };
}
async function main() {
  fixture.listen(0, ip);
  await once(fixture, "listening");
  const upstream = `http://${ip}:${fixture.address().port}`;
  gate = await start("identity", {
    IDENTITY_UI: "hotel",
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
  assert.equal((await inside(b, "/auth/v1/hotel/access.js", first.jar)).status, 403);
  const target = new URL(first.redirect);
  assert.equal(target.origin, origin);
  assert.equal(target.searchParams.get("state"), a.state);
  assert.equal(target.searchParams.get("code_challenge_method"), "S256");
  const page = await inside(a, target.pathname + target.search, first.jar);
  assert.equal(page.status, 200);
  assert(page.text.includes("/auth/v1/hotel/access.js"));
  for (const secret of ["idp=private", "provider-private", "session-private"]) {
    assert(!page.text.includes(secret));
  }
  assert.equal((await inside(a, "/auth/v1/session", first.jar)).status, 403);
  assert.equal((await inside(a, "/auth/v1/hotel/provider", first.jar, {})).status, 403);
  assert.equal((await inside(a, "/auth/v1/hotel/access.js", first.jar)).status, 200);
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
  await exerciseAccounts(upstream);
}
async function exerciseAccounts(upstream) {
  const gateway = await start("identity", {
    IDENTITY_UI: "hotel",
    IDENTITY_UPSTREAM: upstream,
    IDENTITY_ORIGIN: origin,
    IDENTITY_KEY_TRAVELER: key,
    IDENTITY_TLS_CHAIN: cert,
    IDENTITY_TLS_KEY: pem,
    HOTEL_VISIT_KEY: peers.visit,
    HOTEL_ENTRY: upstream,
  });
  const product = await start("traveler", {
    PUBLIC_ORIGIN: origin, HOTEL_ID: instance, HOTEL_ENTRY: upstream,
    CLIENT_KEY: peers.client, IDENTITY_GATEWAY: gateway, IDENTITY_KEY: key,
    OIDC_ISSUER: origin + "/auth/v1/", OIDC_AUTHORIZE: origin + "/auth/v1/oidc/authorize",
    OIDC_TOKEN: upstream + "/token", OIDC_JWKS: upstream + "/jwks",
    OIDC_NATIVE_CLIENT: "ddh-native", AUTH_METHODS: "internal",
    NATIVE_IDENTITY_TRANSPORT: "tunnel",
  });
  ingress = await nativeRoute(origin, product, { pem, cert });
  const post = (lane, path, proof, command) => ingress.send("/client/" + path, {
    method: "POST",
    headers: { ...headers, ...proof, "content-type": "application/json" },
    body: JSON.stringify(command ? { command, data: {} } : {}),
  }, lane);
  function cookie(r, phase) {
    const prefix = "__Host-ddh-traveler-" + phase + "=";
    const found = r.headers.getSetCookie().find((s) => s.startsWith(prefix));
    assert(found && found.includes("; Secure"));
    return found.split(";")[0];
  }
  async function authenticate(lane) {
    const status = await (await ingress.send("/client/info", {}, lane)).json();
    assert.equal(status.instance, instance);
    assert.equal(status.publicOrigin, origin);
    assert.equal(status.approvalOrigin, origin);
    assert.deepEqual(status.nativeModes, ["internal"]);
    const login = await begin("internal", lane);
    const launch = await inside(login, login.path);
    assert.equal(launch.status, 303);
    const target = new URL(launch.redirect);
    assert.equal(target.origin, origin);
    const page = await inside(login, target.pathname + target.search, launch.jar);
    assert.equal(page.status, 200);
    assert(page.text.includes("欢迎回来"));
    assert(!page.text.includes("__Host-only="));
    const accepted = await inside(login, target.pathname, launch.jar, {
      email: lane + "@example.test", password: peers.password,
      pow: secret(), preset: "temporary", cloudAllowed: peers.cloud(lane),
    });
    assert.equal(accepted.status, 202);
    assert(!accepted.text.includes("x-hotel-cloud-receipt"));
    assert(!accepted.text.includes(peers.password));
    const dest = new URL(accepted.json().callback);
    assert.equal(dest.origin, "http://127.0.0.1:34978");
    assert.equal(dest.searchParams.get("state"), login.state);
    assert.equal(dest.pathname, "/client/callback");
    const path = dest.pathname + dest.search;
    const options = { headers: { cookie: login.cookie } };
    assert.equal((await ingress.send(path, options, lane, lane === "a" ? "b" : "a")).status, 403);
    const result = await ingress.send(path, options, lane);
    assert.equal(result.status, 303);
    assert.equal((await ingress.send(path, options, lane)).status, 401);
    assert.equal(await upgrade(login), 401);
    const credentials = {
      cookie: cookie(result, "staged"),
      "x-hotel-visit": result.headers.get("x-hotel-visit"),
      "x-hotel-privacy": result.headers.get("x-hotel-privacy"),
    };
    for (const name of ["x-hotel-visit", "x-hotel-privacy"]) assert(credentials[name]?.length === 43);
    assert.equal((await post(lane, "native-summary", { cookie: credentials.cookie })).status, 403);
    assert.equal((await post(lane, "rpc", credentials, "me")).status, 401);
    return credentials;
  }
  async function review(lane, credentials) {
    const reply = await post(lane, "native-summary", credentials);
    assert.equal(reply.status, 200);
    assert.equal((await post(lane, "native-summary", credentials)).status, 401);
    const summary = await reply.json();
    assert.deepEqual(Object.keys(summary).sort(), ["id", "instance", "loginChoices", "name", "product"]);
    assert.equal(summary.id, peers.users[lane]);
    assert.deepEqual(summary.loginChoices.cloudAllowed, peers.cloud(lane));
    const waiting = { ...credentials, cookie: cookie(reply, "confirm") };
    assert.equal((await post(lane, "rpc", waiting, "catalog")).status, 401);
    return waiting;
  }
  async function confirm(lane, waiting) {
    const reply = await post(lane, "native-confirm", waiting);
    assert.equal(reply.status, 204);
    assert.equal((await post(lane, "native-confirm", waiting)).status, 401);
    const auth = { ...waiting, cookie: cookie(reply, "session") };
    assert.equal((await post(lane, "rpc", auth, "catalog")).status, 401);
    return auth;
  }
  const [a, b] = await Promise.all([authenticate("a"), authenticate("b")]);
  assert.equal((await post("b", "native-summary", { ...b, cookie: a.cookie })).status, 403);
  const [ra, rb] = await Promise.all([review("a", a), review("b", b)]);
  assert.equal(peers.active.size, 0);
  assert.equal(peers.staged.size, 2);
  const aa = await confirm("a", ra);
  assert.equal(peers.active.size, 0);
  assert.equal((await (await post("a", "rpc", aa, "me")).json()).id, peers.users.a);
  const bb = await confirm("b", rb);
  assert.equal((await (await post("b", "rpc", bb, "me")).json()).id, peers.users.b);
  const read = async (lane, proof) => {
    const report = await post(lane, "rpc", proof, "catalog");
    assert.equal(report.status, 200);
    assert.deepEqual(await report.json(), { account: peers.users[lane], result: "library-" + lane });
  };
  await read("a", aa);
  await read("b", bb);
  await read("a", aa);
  for (const which of ["local", "delivery", "policy"]) {
    const waiting = await review("a", await authenticate("a"));
    if (which === "policy") {
      revision++;
      assert.equal((await post("a", "native-confirm", waiting)).status, 403);
    }
    const cancel = which === "delivery" ? await confirm("a", waiting) : waiting;
    assert.equal((await post("a", "logout", cancel)).status, 200);
    assert.equal((await post("a", "native-confirm", waiting)).status, 401);
    assert.equal((await post("a", "rpc", cancel, "me")).status, 401);
    assert.equal(peers.active.size, 2);
    assert.equal(peers.staged.size, 0);
    await read("b", bb);
  }
  for (const [lane, proof] of [["a", aa], ["b", bb]]) {
    assert.equal((await post(lane, "logout", proof)).status, 200);
    assert.equal((await post(lane, "rpc", proof, "me")).status, 401);
    for (const path of ["info", "login", "identity-tunnel", "callback", "native-summary",
      "native-confirm", "rpc", "logout"]) assert(ingress.paths[lane].includes("/client/" + path));
  }
  assert.equal(peers.active.size, 0);
  console.log("Two HTTPS account routes: isolated TLS, cloud choices, callback, local confirmation, business, cancellation and re-entry passed");
}

const watchdog = setTimeout(() => {
  for (const p of children) p.kill();
  throw Error("identity checks timed out");
}, 80000);
try {
  await main();
} finally {
  clearTimeout(watchdog);
  ingress?.close();
  fixture.closeAllConnections();
  fixture.close();
  for (const p of children) if (p.exitCode === null) p.kill();
  rmSync(work, { recursive: true, force: true });
}
