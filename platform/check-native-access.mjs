// Integration test of both real Rust services. The hotel and OIDC endpoints
// are local fixtures. Only the public entry terminates HTTPS.
import assert from "node:assert/strict";
import { setTimeout as delay } from "node:timers/promises";
import { spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer, request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { callback, operation, unpack } from "./checks/native-interaction.mjs";
import { nativeRoute, routeCertificate } from "./checks/native-route.mjs";
import { nativeHotel } from "./checks/native-community.mjs";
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
const { controls } = peers;
const fixture = createServer((req, res) => {
  if (req.url === "/ready") {
    res.setHeader("Content-Type", "application/json");
    res.end(
      JSON.stringify({
        id: instance,
        legal: syntheticPolicy,
        modes: ["internal", "external"],
        loginRevision: controls.revision,
      }),
    );
  } else if (ingress) {
    return peers.respond(req, res);
  } else if (req.url === "/auth/v1/oidc/session") {
    assert.equal(req.method, "POST");
    assert.equal(req.headers.cookie, undefined);
    assert.equal(req.headers["user-agent"], "Daydream-Identity/1");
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
let endpoint;
let gate;
async function begin(mode = "internal", lane, legal = syntheticReceipt, revision = controls.revision) {
  const h = { ...headers, "x-loopback-port": "34978" };
  if (mode === "internal") h["sec-daydream-native"] = "1";
  const before = Date.now();
  const options = {
    method: "POST",
    headers: h,
    body: JSON.stringify({ legal }),
  };
  const path = "/client/login?mode=" + mode;
  const r = lane ? await ingress.send(path, options, lane) : await fetch(endpoint + path, options);
  assert.equal(r.status, 200);
  const cookie = r.headers.get("set-cookie").split(";")[0];
  const data = await r.json();
  assert.equal(data.loginRevision, revision);
  assert.equal(data.mode, mode);
  if (mode === "internal") {
    assert.match(data.nativeProof, /^[A-Za-z0-9_-]{43}$/);
    assert(data.nativeProof !== data.nativeState && !data.authorize.includes(data.nativeProof));
  } else assert(!Object.hasOwn(data, "nativeProof"));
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
  return { cookie, path: new URL(data.authorize).pathname, state: data.nativeState, proof: data.nativeProof, lane };
}
async function exchange(account, path, cookie, form, extra = {}) {
  const credentials = { cookie: account.cookie, ...extra };
  if (account.proof) credentials["x-hotel-interaction"] = account.proof;
  const options = operation(origin, credentials, path, {
    method: form ? "POST" : "GET",
    headers: {
      ...(cookie ? { cookie } : {}),
      ...(form ? {origin, "x-hotel-identity": "1", "content-type": "application/json"} : {}),
    },
    body: form ? JSON.stringify(form) : undefined,
  });
  const url = "/client/identity";
  return account.lane ? ingress.send(url, options, account.lane) : fetch(endpoint + url, options);
}
async function inside(...args) {
  const reply = await unpack(await exchange(...args));
  const jar = reply.headers.get("set-cookie")?.split(";")[0];
  return { ...reply, jar, redirect: reply.headers.get("location") };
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
    HOTEL_ENTRY: upstream,
    HOTEL_VISIT_KEY: peers.visit,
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
  });
  const infoJson = await (await fetch(`${endpoint}/client/info`)).json();
  assert.deepEqual(infoJson.nativeModes, ["internal", "external"]);
  assert.equal(infoJson.authenticated, false);
  assert.equal(infoJson.hasAccounts, false);
  const init = await begin();
  for (const resource of ["/private/status", "/private/grant", "/auth/v1/session",
    "https://other.test/", "//example.test/", "/_ddh/start/../private"]) {
    assert.equal((await exchange(init, resource)).status, 403);
  }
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
  for (const account of [{...a, cookie: ""}, {...a, proof: null},
    {...a, proof: b.proof}, external, {...external, proof: a.proof}]) {
    assert.equal((await exchange(account, account.path)).status, 403);
  }
  for (const extra of [{"sec-fetch-site": "same-origin"}, {origin: "https://other.test"}]) {
    assert.equal((await exchange(a, a.path, undefined, undefined, extra)).status, 403);
  }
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
  assert.equal((await exchange(a, "/auth/v1/session", first.jar)).status, 403);
  assert.equal((await exchange(a, "/auth/v1/hotel/provider", first.jar, {})).status, 403);
  assert.equal((await inside(a, "/auth/v1/hotel/access.js", first.jar)).status, 200);
  assert.equal(
    (
      await fetch(`${endpoint}/client/logout`, {
        method: "POST",
        headers: { ...headers, cookie: a.cookie },
      })
    ).status,
    200,
  );
  assert.equal((await exchange(a, "/auth/v1/hotel/access.js", first.jar)).status, 403);
  assert.equal((await inside(b, b.path)).status, 303);
  controls.revision++;
  assert.equal((await exchange(b, b.path)).status, 403);
  assert.equal(await publicRead(external.path), 303);
  console.log(
    "Identity: isolated tickets, cookie jars, no public fallback, cancellation and policy changes passed",
  );
  await exerciseAccounts(upstream);
  await nativeHotel({
    instance, start, origin, users: peers.users, visit: peers.visit,
    async stop() {
      ingress.close();
      await Promise.all(children.map(async (child) => {
        if (child.exitCode === null && child.signalCode === null) {
          const exited = once(child,"exit");
          child.kill();
          await exited;
        }
      }));
    },
    async connect(name, hotel, client, legal) {
      ingress.close();
      const gatewayKey = secret();
      const gateway=await start("identity", {
        IDENTITY_UI:"hotel", IDENTITY_UPSTREAM:upstream,
        IDENTITY_ORIGIN:origin, ["IDENTITY_KEY_"+name.toUpperCase()]:gatewayKey,
        HOTEL_VISIT_KEY:peers.visit, HOTEL_ENTRY:hotel,
      });
      const product=await start(name,{
        PUBLIC_ORIGIN:origin,HOTEL_ID:instance,HOTEL_ENTRY:hotel,
        CLIENT_KEY:client,IDENTITY_GATEWAY:gateway,IDENTITY_KEY:gatewayKey,
        OIDC_ISSUER:origin+"/auth/v1/",OIDC_AUTHORIZE:origin+"/auth/v1/oidc/authorize",
        OIDC_TOKEN:upstream+"/token",OIDC_JWKS:upstream+"/jwks",
        OIDC_NATIVE_CLIENT:"ddh-native",AUTH_METHODS:"internal",
      });
      ingress=await nativeRoute(origin,product,{pem,cert});
      return {...clientFlow(name,peers.users,()=>[],legal),ingress};
    },
  });
}
async function exerciseAccounts(upstream) {
  const gateway = await start("identity", {
    IDENTITY_UI: "hotel",
    IDENTITY_UPSTREAM: upstream,
    IDENTITY_ORIGIN: origin,
    IDENTITY_KEY_TRAVELER: key,
    HOTEL_VISIT_KEY: peers.visit,
    HOTEL_ENTRY: upstream,
  });
  const product = await start("traveler", {
    PUBLIC_ORIGIN: origin, HOTEL_ID: instance, HOTEL_ENTRY: upstream,
    CLIENT_KEY: peers.client, IDENTITY_GATEWAY: gateway, IDENTITY_KEY: key,
    OIDC_ISSUER: origin + "/auth/v1/", OIDC_AUTHORIZE: origin + "/auth/v1/oidc/authorize",
    OIDC_TOKEN: upstream + "/token", OIDC_JWKS: upstream + "/jwks",
    OIDC_NATIVE_CLIENT: "ddh-native", AUTH_METHODS: "internal",
  });
  ingress = await nativeRoute(origin, product, { pem, cert });
  await ingress.rejectInvalidRoutes();
  const { post, authenticate, review, confirm } = clientFlow("traveler", peers.users, peers.cloud);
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
      controls.revision++;
      assert.equal((await post("a", "native-confirm", waiting)).status, 403);
      // A fresh login must first observe the new advertised revision.
      for (let i=0;i<35;i++) {
        if ((await (await ingress.send("/client/info")).json()).loginRevision === controls.revision) break;
        await delay(100);
      }
    }
    const cancel = which === "delivery" ? await confirm("a", waiting) : waiting;
    assert.equal((await post("a", "logout", cancel)).status, 200);
    assert.equal((await post("a", "native-confirm", waiting)).status, 401);
    assert.equal((await post("a", "rpc", cancel, "me")).status, 401);
    assert.equal(peers.active.size, 2);
    assert.equal(peers.staged.size, 0);
    await read("b", bb);
  }
  // Every stage can be cancelled. Late product responses cannot activate
  // another account or revive a retired login.
  const late = await confirm("a", await review("a", await authenticate("a")));
  const inflight = Promise.withResolvers();
  const resume = Promise.withResolvers();
  controls.activate = async () => { inflight.resolve(); await resume.promise; };
  const waking = post("a", "rpc", late, "me");
  await inflight.promise;
  const closing = post("a", "logout", late);
  try {
    assert.equal((await closing).status, 200);
  } finally {
    controls.activate = null;
    resume.resolve();
  }
  assert([401, 409].includes((await waking).status));
  assert.equal((await post("a", "rpc", late, "me")).status, 401);
  await read("b", bb);
  assert.equal(peers.active.size, 2);
  assert.equal((await post("a", "rpc", aa, "endCloudLogin")).status, 403);
  controls.rejectCleanup = 1;
  for (const [lane, proof] of [["a", aa], ["b", bb]]) {
    const quit = await post(lane, "logout", proof);
    assert.equal(quit.status, lane === "a" ? 202 : 200);
    assert.deepEqual(await quit.json(), { signedOut: true, revoked: lane !== "a" });
    if (lane === "a") {
      assert.equal((await post(lane, "rpc", proof, "me")).status, 401);
      await read("b", bb);
      for (let i = 0; i < 50 && peers.active.size > 1; ++i) await delay(100);
      assert.equal(peers.active.size, 1);
      assert.equal((await post(lane, "logout", proof)).status, 200);
    }
    assert.equal((await post(lane, "rpc", proof, "me")).status, 401);
    for (const path of ["info", "login", "identity", "native-callback", "callback", "native-summary",
      "native-confirm", "rpc", "logout"]) assert(ingress.paths[lane].includes("/client/" + path));
  }
  assert.equal(peers.active.size, 0);
  console.log("Two HTTPS account routes: outer HTTPS, cloud choices, callback, local confirmation, business, cancellation and re-entry passed");
}

function clientFlow(product, users, grants, legal = syntheticReceipt) {
  const post = (lane, path, proof, command) => ingress.send("/client/" + path, {
    method: "POST",
    headers: { ...headers, ...proof, "content-type": "application/json" },
    body: JSON.stringify(command ? { command, data: {} } : {}),
  }, lane);
  function cookie(r, phase) {
    const prefix = "__Host-ddh-" + product + "-" + phase + "=";
    const found = r.headers.getSetCookie().find((s) => s.startsWith(prefix));
    assert(found && found.includes("; Secure"));
    return found.split(";")[0];
  }
  async function authenticate(lane, rejected = false) {
    const status = await (await ingress.send("/client/info", {}, lane)).json();
    assert.equal(status.instance, instance);
    assert.equal(status.publicOrigin, origin);
    assert.equal(status.product, product);
    assert.equal(status.approvalOrigin, origin);
    assert.deepEqual(status.nativeModes, ["internal"]);
    const login = await begin("internal", lane, legal, status.loginRevision);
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
      pow: secret(), preset: "temporary", cloudAllowed: grants(lane),
    });
    assert.equal(accepted.status, 202);
    assert(!accepted.text.includes("x-hotel-cloud-receipt"));
    assert(!accepted.text.includes(peers.password));
    const dest = new URL(accepted.json().callback);
    assert.equal(dest.origin, "http://127.0.0.1:34978");
    assert.equal(dest.searchParams.get("state"), login.state);
    assert.equal(dest.pathname, "/client/callback");
    const path = dest.pathname + dest.search;
    const options = callback(origin, login.cookie, login.proof, dest.searchParams);
    const targetPath = "/client/native-callback";
    assert.equal((await ingress.send(path, {headers: {cookie: login.cookie}}, lane)).status, 403);
    assert.equal((await ingress.send(targetPath,
      callback(origin, login.cookie, secret(), dest.searchParams), lane)).status, 403);
    assert.equal((await ingress.send(targetPath, options, lane, lane === "a" ? "b" : "a")).status, 403);
    const result = await ingress.send(targetPath, options, lane);
    if (rejected) {
      assert.equal(result.status,403);
      assert(!result.headers.has("x-hotel-visit") && !result.headers.has("x-hotel-privacy"));
      return;
    }
    assert.equal(result.status, 303);
    assert.equal((await ingress.send(targetPath, options, lane)).status, 403);
    assert.equal((await exchange(login, login.path)).status, 403);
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
    assert.equal(summary.id, users[lane]);
    assert.deepEqual(summary.loginChoices.cloudAllowed, grants(lane));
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
  return { post, authenticate, review, confirm };
}

const watchdog = setTimeout(() => {
  for (const p of children) p.kill();
  throw Error("identity checks timed out");
}, 150000);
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
