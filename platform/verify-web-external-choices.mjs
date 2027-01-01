// Live PostgreSQL 17 end-to-end verification for:
// 1. Web `external` login with `preset: "custom"` + `cloudPrivacyRead` persisting through
//    real `traveler` (`client.rs`), real `identity`, and real `hotel` (and live `/_ddh/manage` revoke).
// 2. `/client/info` per-request `authenticated` and `hasAccounts` flags (never leaked across
//    callers via `info_cache`).
// 3. Unified 180s ticket TTL (`ticketExpiresAt`) and 300s login expiry (`loginExpiresAt`) on
//    `/private/grant` and `/client/login`.
// 4. Startup diagnostics and refusal of interactive approvals when `HOTEL_VISIT_KEY` lacks
//    `PRIVACY_HOTEL_ENTRY`/`HOTEL_ENTRY`.
import { confirmWeb, reviewLocal } from "./checks/web-confirm.mjs";
import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import {
  createHash,
  createHmac,
  generateKeyPairSync,
  randomBytes,
  sign,
  randomUUID as uuid,
} from "node:crypto";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import pg from "pg";
import { testPort } from "./transfer/test-port.mjs";
import { agreement, readyAccounts, verifyLegal } from "./verify-legal.mjs";
import { sourceFixture } from "./checks/verify-source.mjs";

const dbUrl = process.env.TEST_DATABASE_URL;
assert(
  /^postgres(?:ql)?:\/\/[^/]+@127\.0\.0\.1:\d+\/daydream_test$/.test(dbUrl ?? ""),
  "TEST_DATABASE_URL must target local daydream_test",
);
const binaries = resolve(process.argv[2]);
const root = mkdtempSync(join(tmpdir(), "ddh-web-ext-"));
const children = [];
const assigned = new Set();

async function isolatedPort() {
  for (let n = 0; n < 48; n++) {
    const port = await testPort();
    if (port < 32000 && !assigned.has(port)) {
      assigned.add(port);
      return port;
    }
  }
  throw Error("Unable to allocate test port");
}

const enc = (x) => Buffer.from(JSON.stringify(x)).toString("base64url");

function rawHttp({ port, path, method = "GET", headers = {}, body = undefined }) {
  return new Promise((resolveReq, rejectReq) => {
    const req = httpRequest({ hostname: "127.0.0.1", port, path, method, headers }, async (res) => {
      const chunks = [];
      for await (const chunk of res) chunks.push(chunk);
      const text = Buffer.concat(chunks).toString("utf8");
      resolveReq({
        status: res.statusCode,
        headers: res.headers,
        text,
        json: () => (text ? JSON.parse(text) : {}),
      });
    });
    req.on("error", rejectReq);
    req.end(body);
  });
}

function cookiePair(setCookieHeaders, prefix) {
  const list = Array.isArray(setCookieHeaders)
    ? setCookieHeaders
    : setCookieHeaders
      ? [setCookieHeaders]
      : [];
  for (const raw of list) {
    const first = raw.split(";")[0].trim();
    if (!prefix || first.startsWith(prefix)) return first;
  }
  return undefined;
}

const instance = uuid();
const hotelKeys = Object.fromEntries(
  ["traveler", "admin", "studio"].map((k) => [k, randomBytes(32).toString("hex")]),
);
const identityKey = randomBytes(32).toString("hex");
const visitKey = randomBytes(32);
const dataKey = randomBytes(32);
const syncKey = randomBytes(32);
const builder = generateKeyPairSync("ed25519");
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });

const hotelPort = await isolatedPort();
const identityPort = await isolatedPort();
const travelerPort = await isolatedPort();
const badIdentityPort = await isolatedPort();
const badTravelerPort = await isolatedPort();

const hotelBase = `http://127.0.0.1:${hotelPort}`;
const identityOrigin = `https://auth.example.test:${identityPort}`;
const identityHost = new URL(identityOrigin).host;
const badIdentityOrigin = `https://auth-bad.example.test:${badIdentityPort}`;
const badIdentityHost = new URL(badIdentityOrigin).host;
const travelerOrigin = "https://traveler.example.test";

const issuedCodes = new Map();
const authBySession = new Map();
const antiForgery = randomBytes(24).toString("base64url");
const oidcServer = createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const rawBody = Buffer.concat(chunks).toString("utf8");
  if (req.url === "/jwks") {
    res.setHeader("Content-Type", "application/json");
    return res.end(
      JSON.stringify({
        keys: [
          {
            kid: "web-ext-test",
            alg: "RS256",
            use: "sig",
            ...rsa.publicKey.export({ format: "jwk" }),
          },
        ],
      }),
    );
  }
  if (req.url === "/token") {
    const form = new URLSearchParams(rawBody);
    const code = form.get("code");
    const entry = issuedCodes.get(code);
    if (!entry) return res.writeHead(400).end(JSON.stringify({ error: "invalid_grant" }));
    issuedCodes.delete(code);
    assert.equal(form.get("client_id"), entry.clientId);
    assert.equal(form.get("redirect_uri"), entry.redirectUri);
    assert.equal(
      createHash("sha256").update(form.get("code_verifier")).digest("base64url"),
      entry.codeChallenge,
    );
    const now = Math.floor(Date.now() / 1000);
    const headerAndClaims = `${enc({ alg: "RS256", kid: "web-ext-test" })}.${enc({
      iss: `${identityOrigin}/auth/v1/`,
      aud: entry.clientId,
      sub: entry.subject,
      iat: now,
      exp: now + 600,
      nonce: entry.nonce,
      auth_time: now,
    })}`;
    const idToken = `${headerAndClaims}.${sign(
      "RSA-SHA256",
      Buffer.from(headerAndClaims),
      rsa.privateKey,
    ).toString("base64url")}`;
    res.setHeader("Content-Type", "application/json");
    return res.end(JSON.stringify({ id_token: idToken }));
  }
  const url = new URL(req.url, identityOrigin);
  if (url.pathname === "/auth/v1/oidc/session" && req.method === "POST") {
    const sid = randomBytes(16).toString("hex");
    res.writeHead(201, {
      "Content-Type": "application/json",
      "Set-Cookie": `__Host-only=${sid}; Path=/; HttpOnly; Secure`,
    });
    return res.end(JSON.stringify({ csrf_token: antiForgery, id: sid }));
  }
  const sidMatch = (req.headers.cookie ?? "").match(/__Host-only=([0-9a-f]+)/);
  if (!sidMatch) return res.writeHead(403).end();
  const sid = sidMatch[1];
  if (url.pathname === "/auth/v1/oidc/authorize" && req.method === "GET") {
    authBySession.set(sid, {
      state: url.searchParams.get("state"),
      nonce: url.searchParams.get("nonce"),
      codeChallenge: url.searchParams.get("code_challenge"),
      redirectUri: url.searchParams.get("redirect_uri"),
      clientId: url.searchParams.get("client_id"),
    });
    res.setHeader("Content-Type", "text/html");
    return res.end("provider");
  }
  if (url.pathname === "/auth/v1/pow" && req.method === "POST") {
    res.setHeader("Content-Type", "text/plain");
    return res.end("test-proof");
  }
  if (url.pathname === "/auth/v1/oidc/authorize" && req.method === "POST") {
    assert.equal(req.headers["x-csrf-token"], antiForgery);
    const data = JSON.parse(rawBody || "{}");
    const pending = authBySession.get(sid);
    assert(pending, "missing pending authorize state");
    const subject = data.email.split("@")[0];
    const code = randomBytes(24).toString("base64url");
    issuedCodes.set(code, { ...pending, subject });
    res.writeHead(202, {
      location: `${pending.redirectUri}?code=${code}&state=${pending.state}`,
    });
    return res.end();
  }
  if (url.pathname === "/auth/v1/users/register" && req.method === "GET") {
    return res.writeHead(404).end();
  }
  res.writeHead(404).end();
});

const db = new pg.Client({ connectionString: dbUrl });
const registry = await sourceFixture(db);

async function startBin(name, port, env, healthPath, captureStderr = false) {
  const exe = join(binaries, name + (process.platform === "win32" ? ".exe" : ""));
  const stderrLog = [];
  const child = spawn(exe, [], {
    cwd: root,
    env: {
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      TMP: root,
      TEMP: root,
      HOTEL_ID: instance,
      HOTEL_BIND: `127.0.0.1:${port}`,
      ...env,
    },
    stdio: ["ignore", "pipe", captureStderr ? "pipe" : "inherit"],
    windowsHide: true,
  });
  children.push(child);
  if (captureStderr && child.stderr) {
    child.stderr.on("data", (chunk) => stderrLog.push(chunk.toString("utf8")));
  }
  const ready = new Promise((res, rej) => {
    child.on("error", rej);
    child.once("exit", (c) => rej(Error(`${name} exited early with ${c}`)));
    child.stdout.on("data", (buf) => {
      if (buf.toString().includes("listening on")) res();
    });
  });
  if (healthPath) {
    for (let i = 0; i < 120; i++) {
      if (child.exitCode !== null) throw Error(`${name} failed to start`);
      if (
        await fetch(`http://127.0.0.1:${port}${healthPath}`)
          .then((r) => r.ok)
          .catch(() => false)
      ) {
        return { child, stderr: () => stderrLog.join("") };
      }
      await delay(100);
    }
    throw Error(`${name} startup timed out`);
  }
  const timer = new AbortController();
  try {
    await Promise.race([
      ready,
      delay(15000, null, { signal: timer.signal }).then(() => {
        throw Error(`${name} startup timed out`);
      }),
    ]);
  } finally {
    timer.abort();
  }
  return { child, stderr: () => stderrLog.join("") };
}

async function directRpc(
  command,
  data = {},
  product = "traveler",
  status = 200,
  subject = "alice",
  key = hotelKeys[product],
  pushSession = undefined,
  interactive = false,
  sequence = undefined,
) {
  const legalSequence =
    sequence ??
    (pushSession && !interactive
      ? (
          await db.query(
            "SELECT e.sequence::text AS id FROM legal_event e JOIN traveler a ON a.id=e.account WHERE a.subject=$1 AND e.issue=(SELECT digest FROM legal_issue WHERE scope='hotel' ORDER BY revision DESC LIMIT 1) AND e.purpose='' AND e.action='accepted' ORDER BY e.sequence DESC LIMIT 1",
            [subject],
          )
        ).rows.map((row) => Number(row.id))[0]
      : undefined);
  const r = await fetch(`${hotelBase}/v2`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-hotel-key": key },
    body: JSON.stringify({
      subject,
      interactive,
      pushSession,
      legalSequence,
      authenticated: Math.floor(Date.now() / 1000),
      visitExpires: Math.floor(Date.now() / 1000) + 3600,
      command,
      data,
      product,
      instance,
    }),
  });
  const text = await r.text();
  const value = text ? JSON.parse(text) : {};
  assert.ok([status].flat().includes(r.status), `${command} ${r.status} ${JSON.stringify(value)}`);
  return value;
}

async function run() {
  oidcServer.listen(0, "127.0.0.1");
  await once(oidcServer, "listening");
  const oidcPort = oidcServer.address().port;

  await db.connect();
  const schema = `web_ext_${randomBytes(8).toString("hex")}`;
  await db.query(`CREATE SCHEMA ${schema}`);
  await db.query(`SET search_path=${schema}`);
  const dbWithSchema = new URL(dbUrl);
  dbWithSchema.searchParams.set("options", `-csearch_path=${schema}`);
  writeFileSync(join(root, "daydream.volume"), instance);

  const webTraveler = join(root, "web-traveler");
  mkdirSync(webTraveler, { recursive: true });
  writeFileSync(join(webTraveler, "index.html"), '<html data-product="traveler"></html>');

  await startBin(
    "hotel",
    hotelPort,
    {
      FILE_ROOT: root,
      FILE_RESERVE_PERCENT: "0",
      PUBLIC_GIT_ORIGIN: registry.origin,
      DATABASE_URL: dbWithSchema.href,
      HOTEL_INITIAL_LOGIN_MODES: "external,internal",
      HOTEL_VISIT_KEY: visitKey.toString("base64url"),
      HOTEL_DATA_KEY: dataKey.toString("base64url"),
      HOTEL_SYNC_KEY: syncKey.toString("base64url"),
      BUILDER_PUBLIC_KEY: builder.publicKey.export({ format: "jwk" }).x,
      KEY_ADMIN: hotelKeys.admin,
      KEY_STUDIO: hotelKeys.studio,
      KEY_TRAVELER: hotelKeys.traveler,
    },
    "/ready",
  );
  await startBin("identity", identityPort, {
    IDENTITY_ORIGIN: identityOrigin,
    IDENTITY_UPSTREAM: `http://127.0.0.1:${oidcPort}`,
    PRIVACY_HOTEL_ENTRY: hotelBase,
    HOTEL_VISIT_KEY: visitKey.toString("base64url"),
    IDENTITY_KEY_TRAVELER: identityKey,
    IDENTITY_WEB_CALLBACK_TRAVELER: `${travelerOrigin}/client/callback`,
    IDENTITY_UI: "hotel",
  });
  await registry.setup();
  await db.query(
    "insert into traveler(subject,name,operator,creator) values ('alice','Alice',true,true),('bob','Bob',false,false)",
  );
  const legal = agreement(await verifyLegal({ db, rpc: directRpc }));
  await readyAccounts(db);

  await startBin(
    "traveler",
    travelerPort,
    {
      ENABLE_WEB: "1",
      WEB_CAPABILITIES: "dreams,localCompute,localState,records,functions,mediaPlayback,notifications,network,backgroundRun,privacy,devices,studio,admin,files,fileUpload,delegation,clipboard,location,camera,microphone",
      WEB_ROOT: webTraveler,
      PUBLIC_ORIGIN: travelerOrigin,
      HOTEL_ENTRY: hotelBase,
      CLIENT_KEY: hotelKeys.traveler,
      IDENTITY_GATEWAY: `http://127.0.0.1:${identityPort}`,
      IDENTITY_KEY: identityKey,
      OIDC_CLIENT: "web-traveler",
      OIDC_NATIVE_CLIENT: "native-traveler",
      OIDC_ISSUER: `${identityOrigin}/auth/v1/`,
      OIDC_AUTHORIZE: `${identityOrigin}/auth/v1/oidc/authorize`,
      OIDC_TOKEN: `http://127.0.0.1:${oidcPort}/token`,
      OIDC_JWKS: `http://127.0.0.1:${oidcPort}/jwks`,
      AUTH_METHODS: "external,internal",
    },
    "/client/info",
  );

  // 1. Cold unauthenticated /client/info reports authenticated=false, hasAccounts=false.
  const coldInfo = await rawHttp({ port: travelerPort, path: "/client/info" });
  assert.equal(coldInfo.status, 200);
  assert.equal(coldInfo.json().authenticated, false);
  assert.equal(coldInfo.json().hasAccounts, false);

  // 2. Verify B3 unified 180s ticket TTL + 300s login expiry on POST /client/login?mode=external.
  const beforeStart = Date.now();
  const startRes = await rawHttp({
    port: travelerPort,
    path: "/client/login?mode=external",
    method: "POST",
    headers: {
      origin: travelerOrigin,
      "x-daydream": "4",
      "content-type": "application/json",
    },
    body: JSON.stringify({ legal }),
  });
  assert.equal(startRes.status, 200, startRes.text);
  const startBody = startRes.json();
  assert.equal(startBody.mode, "external");
  assert.equal(startBody.loginRevision, coldInfo.json().loginRevision);
  assert(!Object.hasOwn(startBody, "nativeProof") && !Object.hasOwn(startBody, "nativeState"));
  const ticketDelta = startBody.ticketExpiresAt - beforeStart;
  const loginDelta = startBody.loginExpiresAt - beforeStart;
  assert(
    ticketDelta >= 150_000 && ticketDelta <= 185_000,
    `expected ~180s ticketExpiresAt, got delta ${ticketDelta}ms`,
  );
  assert(
    loginDelta >= 270_000 && loginDelta <= 305_000,
    `expected ~300s loginExpiresAt, got delta ${loginDelta}ms`,
  );
  const pendingCookie = cookiePair(startRes.headers["set-cookie"], "__Host-ddh-traveler-pending=");
  assert(pendingCookie, "missing pending cookie");

  // 3. Follow identity launch -> authorize HTML -> check C5.1 disclosure card markup.
  const ticketUrl = new URL(startBody.authorize);
  const launchRes = await rawHttp({
    port: identityPort,
    path: ticketUrl.pathname + ticketUrl.search,
    method: "GET",
    headers: { host: identityHost },
  });
  assert.equal(launchRes.status, 303);
  const idCookie = cookiePair(launchRes.headers["set-cookie"], "__Host-ddh-identity=");
  assert(idCookie, "missing identity gate cookie");
  const authUrl = new URL(launchRes.headers.location);

  const authPage = await rawHttp({
    port: identityPort,
    path: authUrl.pathname + authUrl.search,
    method: "GET",
    headers: { host: identityHost, cookie: idCookie },
  });
  assert.equal(authPage.status, 200);
  assert(authPage.text.includes('<details id="cloudPermsDisclosure"'));
  assert(!authPage.text.includes('<details id="cloudPermsDisclosure" open'));
  assert(authPage.text.includes("高风险云端权限（默认全部关闭）"));

  // 4. Submit Web `external` login with `preset: "custom"` + `cloudPrivacyRead` checked.
  const postAuth = await rawHttp({
    port: identityPort,
    path: "/auth/v1/oidc/authorize",
    method: "POST",
    headers: {
      host: identityHost,
      origin: identityOrigin,
      cookie: idCookie,
      "x-hotel-identity": "1",
      "content-type": "application/json",
    },
    body: JSON.stringify({
      email: "alice@example.test",
      password: "valid-password",
      pow: "test-proof",
      preset: "custom",
      cloudAllowed: ["cloudPrivacyRead"],
      cloudPrivacy: true,
    }),
  });
  assert.equal(postAuth.status, 202, postAuth.text);
  const privacyCookie = cookiePair(postAuth.headers["set-cookie"], "__Host-ddh-privacy-");
  assert(privacyCookie, "missing privacy browser cookie");
  const cbUrl = new URL(postAuth.json().callback);

  // 5. Complete Web OIDC callback -> verify session cookie, /client/info authenticated isolation,
  //    and persisted `preset: "custom"` + `cloudPrivacyRead: true`.
  const cbRes = await rawHttp({
    port: travelerPort,
    path: `/client/callback${cbUrl.search}`,
    method: "GET",
    headers: { cookie: pendingCookie },
  });
  assert.equal(cbRes.status, 303, cbRes.text);
  const localEndpoint = "http://127.0.0.1:" + travelerPort;
  const sessionCookie = await confirmWeb(localEndpoint, cbRes, { permit: ["notifications"] });
  assert(sessionCookie, "missing traveler session cookie");

  // /client/info MUST reflect per-request auth without leaking across info_cache!
  const authedInfo = await rawHttp({
    port: travelerPort,
    path: "/client/info",
    headers: { cookie: sessionCookie },
  });
  assert.equal(authedInfo.status, 200);
  assert.equal(authedInfo.json().authenticated, true);
  assert.equal(authedInfo.json().hasAccounts, true);

  const anonInfo = await rawHttp({ port: travelerPort, path: "/client/info" });
  assert.equal(anonInfo.status, 200);
  assert.equal(anonInfo.json().authenticated, false);
  assert.equal(anonInfo.json().hasAccounts, false);

  const callRpc = async (command, data = {}, ctx = undefined) => {
    const headers = {
      origin: travelerOrigin,
      "x-daydream": "4",
      "content-type": "application/json",
      cookie: sessionCookie,
    };
    if (ctx) headers["x-daydream-context"] = ctx;
    const res = await rawHttp({
      port: travelerPort,
      path: "/client/rpc",
      method: "POST",
      headers,
      body: JSON.stringify({ command, data }),
    });
    assert.equal(res.status, 200, `${command} failed: ${res.status} ${res.text}`);
    return res.json();
  };

  const me1 = await callRpc("me");
  assert.equal(me1.loginChoices.preset, "custom");
  assert.equal(me1.loginChoices.cloudPrivacy, true);
  assert.deepEqual(me1.loginChoices.cloudAllowed, ["cloudPrivacyRead"]);
  assert(typeof me1.loginChoices.expires === "number" && me1.loginChoices.expires > 0);

  // Second `me` call (VisitPanel refresh) MUST retain `custom` + `cloudPrivacyRead`.
  const me2 = await callRpc("me", {}, me1.context);
  assert.equal(me2.loginChoices.preset, "custom");
  assert.equal(me2.loginChoices.cloudPrivacy, true);
  assert.deepEqual(me2.loginChoices.cloudAllowed, ["cloudPrivacyRead"]);

  // Open /_ddh/manage on the Web external session and revoke `cloudPrivacyRead`.
  const manage = await callRpc("openCloudManage", { kind: "login" }, me1.context);
  assert.equal(manage.state, "pending");
  assert.equal(manage.mode, "external");
  assert.equal(manage.url, `${identityOrigin}/_ddh/manage/${manage.id}`);
  assert(!Object.hasOwn(manage, "transport"));
  const managePath = new URL(manage.url).pathname;
  const missingSession = await rawHttp({
    port: identityPort,
    path: managePath,
    headers: { host: identityHost, "sec-fetch-dest": "document" },
  });
  assert.equal(missingSession.status, 403);
  const manageGet = await rawHttp({
    port: identityPort,
    path: managePath,
    headers: { host: identityHost, cookie: privacyCookie, "sec-fetch-dest": "document" },
  });
  assert.equal(manageGet.status, 200);
  const csrf = manageGet.text.match(/name="csrf" value="([^"]+)"/)?.[1];
  assert(csrf, "missing manage CSRF");
  const managePost = await rawHttp({
    port: identityPort,
    path: managePath,
    method: "POST",
    headers: {
      host: identityHost,
      origin: identityOrigin,
      cookie: privacyCookie,
      "sec-fetch-site": "same-origin",
      "sec-fetch-dest": "document",
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({ csrf, op: "revoke_login", scope: "cloudPrivacyRead" }).toString(),
  });
  assert.equal(managePost.status, 200);
  const checked = await callRpc("checkManagePrompt", { prompt: manage.id }, me1.context);
  assert.equal(checked.state, "completed");

  const meAfterRevoke = await callRpc("me", {}, me1.context);
  assert.equal(meAfterRevoke.loginChoices.preset, "custom");
  assert.equal(meAfterRevoke.loginChoices.cloudPrivacy, false);
  assert.deepEqual(meAfterRevoke.loginChoices.cloudAllowed, []);

  // An independently reviewed local withdrawal changes this visit only.
  const manageLocal = (status) => callRpc("manageLocalPermissions", { status }, me1.context);
  assert.deepEqual(me1.loginChoices.localAllowed, ["notifications"]);
  assert.equal((await manageLocal(false)).url, "./client/permissions");
  assert.equal((await manageLocal(true)).state, "pending");
  await reviewLocal(localEndpoint, sessionCookie, null);
  assert.equal((await manageLocal(true)).state, "cancelled");
  assert.deepEqual((await callRpc("me")).loginChoices.localAllowed, ["notifications"]);
  await manageLocal(false);
  await reviewLocal(localEndpoint, sessionCookie, ["notifications"]);
  const changed = await manageLocal(true);
  assert.equal(changed.state, "completed");
  assert.deepEqual(changed.revoked, ["notifications"]);
  const afterLocal = await callRpc("me");
  assert.deepEqual(afterLocal.loginChoices.localAllowed, []);
  assert.deepEqual(afterLocal.loginChoices.cloudAllowed, []);

  // Verify stashed multi-account state (`action: "add"`) sets authenticated=false, hasAccounts=true.
  const stashRes = await rawHttp({
    port: travelerPort,
    path: "/client/accounts",
    method: "POST",
    headers: {
      origin: travelerOrigin,
      "x-daydream": "4",
      "x-daydream-context": me1.context,
      "content-type": "application/json",
      cookie: sessionCookie,
    },
    body: JSON.stringify({ action: "add" }),
  });
  assert.equal(stashRes.status, 200, stashRes.text);
  const stashedCookie = cookiePair(stashRes.headers["set-cookie"], "__Host-ddh-traveler-session=");
  assert(stashedCookie, "missing rotated session cookie after stash");
  const stashedInfo = await rawHttp({
    port: travelerPort,
    path: "/client/info",
    headers: { cookie: stashedCookie },
  });
  assert.equal(stashedInfo.json().authenticated, false);
  assert.equal(stashedInfo.json().hasAccounts, true);

  // 6. Verify B5 startup warnings + explicit 503 codes on misconfigured identity/product gateways!
  const statusDenied = await rawHttp({ port: identityPort, path: "/private/status" });
  assert.equal(statusDenied.status, 403);
  const statusOk = await rawHttp({
    port: identityPort,
    path: "/private/status",
    headers: { "x-identity-key": identityKey },
  });
  assert.equal(statusOk.status, 200);
  assert.deepEqual(statusOk.json(), {
    origin: identityOrigin,
    product: "traveler",
    webCallback: `${travelerOrigin}/client/callback`,
    visitKeyConfigured: true,
    privacyEntryConfigured: true,
  });

  // A signing key alone does not configure the private approval service.
  const badId = await startBin(
    "identity",
    badIdentityPort,
    {
      IDENTITY_ORIGIN: badIdentityOrigin,
      IDENTITY_UPSTREAM: `http://127.0.0.1:${oidcPort}`,
      HOTEL_VISIT_KEY: visitKey.toString("base64url"),
      IDENTITY_KEY_TRAVELER: identityKey,
      IDENTITY_UI: "hotel",
    },
    undefined,
    true,
  );
  await delay(200);
  assert(
    badId.stderr().includes("PRIVACY_HOTEL_ENTRY_MISSING"),
    `expected PRIVACY_HOTEL_ENTRY_MISSING startup warning, got: ${badId.stderr()}`,
  );
  const badStatus = await rawHttp({
    port: badIdentityPort,
    path: "/private/status",
    headers: { "x-identity-key": identityKey },
  });
  assert.deepEqual(badStatus.json(), {
    origin: badIdentityOrigin,
    product: "traveler",
    webCallback: null,
    visitKeyConfigured: true,
    privacyEntryConfigured: false,
  });
  // Direct /_ddh/manage probe with validly formatted privacy cookie returns 503 PRIVACY_HOTEL_ENTRY_UNCONFIGURED.
  const dummyOp = randomBytes(32).toString("hex");
  const dummyMac = createHmac("sha256", visitKey)
    .update(JSON.stringify(["ddh-cloud-privacy-v1", "browser", [dummyOp, "external"]]))
    .digest("base64url");
  const dummyCookie = `__Host-ddh-privacy-${createHash("sha256").update(dummyOp).digest("hex").slice(0, 24)}=${dummyMac}`;
  const unconfiguredManage = await rawHttp({
    port: badIdentityPort,
    path: `/_ddh/manage/${uuid()}`,
    headers: { host: badIdentityHost, cookie: dummyCookie, "sec-fetch-dest": "document" },
  });
  assert.equal(unconfiguredManage.status, 503, unconfiguredManage.text);
  assert.equal(unconfiguredManage.json().error, "PRIVACY_HOTEL_ENTRY_UNCONFIGURED");

  // Native internal login must fail closed when cloud approval is unavailable.
  const badTraveler = await startBin(
    "traveler",
    badTravelerPort,
    {
      PUBLIC_ORIGIN: travelerOrigin,
      HOTEL_ENTRY: hotelBase,
      CLIENT_KEY: hotelKeys.traveler,
      IDENTITY_GATEWAY: `http://127.0.0.1:${badIdentityPort}`,
      IDENTITY_KEY: identityKey,
      OIDC_NATIVE_CLIENT: "native-traveler",
      OIDC_ISSUER: `${badIdentityOrigin}/auth/v1/`,
      OIDC_AUTHORIZE: `${badIdentityOrigin}/auth/v1/oidc/authorize`,
      OIDC_TOKEN: `http://127.0.0.1:${oidcPort}/token`,
      OIDC_JWKS: `http://127.0.0.1:${oidcPort}/jwks`,
      AUTH_METHODS: "internal,external",
    },
    "/client/info",
    true,
  );
  // Wait briefly for the asynchronous startup readiness probe.
  for (let i = 0; i < 30; i++) {
    if (badTraveler.stderr().includes("IDENTITY_PRIVACY_ENTRY_MISSING")) break;
    await delay(100);
  }
  assert(
    badTraveler.stderr().includes("IDENTITY_PRIVACY_ENTRY_MISSING"),
    `expected IDENTITY_PRIVACY_ENTRY_MISSING warning, got: ${badTraveler.stderr()}`,
  );
  const affected = await rawHttp({ port: badTravelerPort, path: "/client/info" });
  assert.equal(affected.status, 200);
  assert.deepEqual(affected.json().modes, ["external"]);
  const unavailable = await rawHttp({
    port: badTravelerPort,
    path: "/client/login?mode=internal",
    method: "POST",
    headers: {
      origin: travelerOrigin,
      "x-daydream": "4",
      "x-loopback-port": "54321",
      "sec-daydream-native": "1",
      "content-type": "application/json",
    },
    body: JSON.stringify({ legal }),
  });
  assert.equal(unavailable.status, 503);
  assert.equal(unavailable.json().error, "GATEWAY_UNAVAILABLE");
  assert.equal(unavailable.headers["set-cookie"], undefined);

  console.log(
    "Web external custom+cloudPrivacyRead persistence, /client/info authenticated isolation, 180s ticket TTL, and B5 startup diagnostics passed",
  );
}

const watchdog = setTimeout(() => {
  for (const c of children) c.kill();
  throw Error("verify-web-external-choices timed out");
}, 60000);

try {
  await run();
} finally {
  clearTimeout(watchdog);
  oidcServer.closeAllConnections();
  oidcServer.close();
  await db.end().catch(() => {});
  try {
    await registry.close();
  } catch {}
  for (const c of children) if (c.exitCode === null) c.kill();
  const timer = new AbortController();
  try {
    await Promise.all(
      children.map((c) =>
        c.exitCode === null
          ? Promise.race([once(c, "exit"), delay(1500, null, { signal: timer.signal })])
          : Promise.resolve(),
      ),
    );
  } finally {
    timer.abort();
  }
  try {
    rmSync(root, { recursive: true, force: true, maxRetries: 5 });
  } catch {}
}
