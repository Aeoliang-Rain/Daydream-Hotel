// Live PostgreSQL 17 end-to-end verification of R11 login presets & cloud high-risk
// permission enforcement through real `client.rs` (traveler + studio), real `identity`,
// and real `hotel`.
//
// Proves BOTH:
// 1. Default interactive human presets (`personal`, `temporary`, `incognito`) with
//    `cloudAllowed: []` (carrying `fromClientProxy: true`, `visitRequired: true`, and
//    verified `visit`) succeed across traveler `delete`, `fileDelete`, `records kvDelete`,
//    `network`, `notifications send`, `dreamInvoke`, `callFunction` (`payment`), and
//    Studio `publish` + `studioData activate` (no false `403 LOGIN_PERMISSION_DENIED`).
// 2. Non-interactive / `script` preset / login-bound automation tool (`x-hotel-login-tool`) /
//    paired automation (`pairedReader` / `x-hotel-automation`) callers fail closed with
//    `403 LOGIN_PERMISSION_DENIED` on all 5 cloud high-risk permissions (`studioPublish`,
//    `payment`, `destructiveDelete`, `outboundSend`, `crossDreamDelegation`) unless actively
//    pre-approved in the verified visit token, after `/_ddh/manage` revocation, when native
//    headers are stripped, or when `data.interactive: true` is forged.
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
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import pg from "../apps/api/node_modules/pg/esm/index.mjs";
import { testPort } from "./transfer/test-port.mjs";
import { prepareConnectors } from "./verify-functions.mjs";
import { agreement, readyAccounts, verifyLegal } from "./verify-legal.mjs";
import { fixtureSource, sourceFixture } from "./checks/verify-source.mjs";

const dbUrl = process.env.TEST_DATABASE_URL;
assert(
  /^postgres(?:ql)?:\/\/[^/]+@127\.0\.0\.1:\d+\/daydream_test$/.test(dbUrl ?? ""),
  `TEST_DATABASE_URL must target local daydream_test: ${dbUrl}`,
);
const binaries = resolve(process.argv[2]);
const root = mkdtempSync(join(tmpdir(), "ddh-r1-"));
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

const hash = (data) => createHash("sha256").update(data).digest("hex");
const enc = (x) => Buffer.from(JSON.stringify(x)).toString("base64url");
const canonical = (v) =>
  Array.isArray(v)
    ? v.map(canonical)
    : v && typeof v === "object"
      ? Object.fromEntries(
          Object.keys(v)
            .sort()
            .map((k) => [k, canonical(v[k])]),
        )
      : v;

function packageDigest(pkg) {
  const meta = structuredClone(pkg);
  for (const layer of Object.values(meta.layers)) layer.body = undefined;
  return hash(JSON.stringify(canonical(meta)));
}

// Minimal valid guest WASM matching verify-functions.mjs ABI.
function checkModule() {
  const value = Buffer.from('{"value":{"accepted":true}}');
  const head = Buffer.from(
    "0061736d01000000010a0260017f017f6000017e03030200010503010001072303066d656d6f72790200096464685f696e70757400000a6464685f696e766f6b6500010a0c0205004180010b040042",
    "hex",
  );
  return Buffer.concat([
    head,
    Buffer.from([value.length, 11, 11, value.length + 6, 1, 0, 65, 0, 11, value.length]),
    value,
  ]);
}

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
const identityKeys = {
  traveler: randomBytes(32).toString("hex"),
  studio: randomBytes(32).toString("hex"),
};
const visitKey = randomBytes(32);
const dataKey = randomBytes(32);
const syncKey = randomBytes(32);
const builder = generateKeyPairSync("ed25519");
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });

const hotelPort = await isolatedPort();
const identityPort = await isolatedPort();
const travelerPort = await isolatedPort();
const studioPort = await isolatedPort();

const hotelBase = `http://127.0.0.1:${hotelPort}`;
const identityOrigin = `https://auth.example.test:${identityPort}`;
const identityHost = new URL(identityOrigin).host;
const travelerOrigin = "https://traveler.example.test";
const studioOrigin = "https://studio.example.test";

// Upstream Rauthy-compatible OIDC/auth fixture for real `identity` + token/JWKS for `client.rs`.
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
          { kid: "r1-test", alg: "RS256", use: "sig", ...rsa.publicKey.export({ format: "jwk" }) },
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
    const headerAndClaims = `${enc({ alg: "RS256", kid: "r1-test" })}.${enc({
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
const connectors = await prepareConnectors(root);

async function startBin(name, port, env, healthPath) {
  const exe = join(binaries, name + (process.platform === "win32" ? ".exe" : ""));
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
    stdio: ["ignore", "pipe", "inherit"],
    windowsHide: true,
  });
  children.push(child);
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
        return;
      }
      await delay(100);
    }
    throw Error(`${name} startup timed out`);
  }
  await Promise.race([
    ready,
    delay(15000).then(() => {
      throw Error(`${name} startup timed out`);
    }),
  ]);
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

async function runSuite() {
  oidcServer.listen(0, "127.0.0.1");
  await once(oidcServer, "listening");
  const oidcPort = oidcServer.address().port;

  await db.connect();
  const schema = `r1_${randomBytes(8).toString("hex")}`;
  await db.query(`CREATE SCHEMA ${schema}`);
  await db.query(`SET search_path=${schema}`);
  const dbWithSchema = new URL(dbUrl);
  dbWithSchema.searchParams.set("options", `-csearch_path=${schema}`);
  writeFileSync(join(root, "daydream.volume"), instance);

  const webTraveler = join(root, "web-traveler");
  const webStudio = join(root, "web-studio");
  mkdirSync(webTraveler, { recursive: true });
  mkdirSync(webStudio, { recursive: true });
  writeFileSync(join(webTraveler, "index.html"), '<html data-product="traveler"></html>');
  writeFileSync(join(webStudio, "index.html"), '<html data-product="studio"></html>');

  await startBin(
    "hotel",
    hotelPort,
    {
      FILE_ROOT: root,
      FILE_RESERVE_PERCENT: "0",
      PUBLIC_GIT_ORIGIN: registry.origin,
      ...connectors.env,
      DATABASE_URL: dbWithSchema.href,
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
    IDENTITY_KEY_TRAVELER: identityKeys.traveler,
    IDENTITY_KEY_STUDIO: identityKeys.studio,
    IDENTITY_WEB_CALLBACK_TRAVELER: `${travelerOrigin}/client/callback`,
    IDENTITY_WEB_CALLBACK_STUDIO: `${studioOrigin}/client/callback`,
    IDENTITY_UI: "hotel",
  });
  await startBin(
    "traveler",
    travelerPort,
    {
      ENABLE_WEB: "1",
      WEB_ROOT: webTraveler,
      PUBLIC_ORIGIN: travelerOrigin,
      HOTEL_ENTRY: hotelBase,
      CLIENT_KEY: hotelKeys.traveler,
      IDENTITY_GATEWAY: `http://127.0.0.1:${identityPort}`,
      IDENTITY_KEY: identityKeys.traveler,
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
  await startBin(
    "studio",
    studioPort,
    {
      ENABLE_WEB: "1",
      WEB_ROOT: webStudio,
      PUBLIC_ORIGIN: studioOrigin,
      HOTEL_ENTRY: hotelBase,
      CLIENT_KEY: hotelKeys.studio,
      IDENTITY_GATEWAY: `http://127.0.0.1:${identityPort}`,
      IDENTITY_KEY: identityKeys.studio,
      OIDC_CLIENT: "web-studio",
      OIDC_NATIVE_CLIENT: "native-studio",
      OIDC_ISSUER: `${identityOrigin}/auth/v1/`,
      OIDC_AUTHORIZE: `${identityOrigin}/auth/v1/oidc/authorize`,
      OIDC_TOKEN: `http://127.0.0.1:${oidcPort}/token`,
      OIDC_JWKS: `http://127.0.0.1:${oidcPort}/jwks`,
      AUTH_METHODS: "external,internal",
    },
    "/client/info",
  );

  await registry.setup();
  await db.query(
    "insert into traveler(subject,name,operator,creator) values ('alice','Alice',true,true),('bob','Bob',false,false)",
  );
  const legal = agreement(await verifyLegal({ db, rpc: directRpc }));
  await readyAccounts(db);

  // Enable required SDK policies for network, notifications, delegation, and cloud compute.
  let { revision: policyRev } = await directRpc("sdkPolicy", {}, "admin");
  for (const cap of [
    "cloudCompute",
    "netRequest",
    "netPublic",
    "notifyInstant",
    "notifyRemote",
    "dreamInvoke",
    "automationRead",
  ]) {
    policyRev = (
      await directRpc(
        "setSdkPolicy",
        { revision: policyRev, cap, mode: "open", rules: [] },
        "admin",
      )
    ).revision;
  }
  const fnPol = await directRpc("functionPolicy", {}, "admin");
  await directRpc(
    "setFunctionPolicy",
    { revision: fnPol.revision, enabled: true, network: "approval", perMinute: 60 },
    "admin",
  );

  // Helper to publish a signed SDK 5 example dream (or custom package) via direct admin/studio setup.
  async function publishSdk5(pkg, slug, title, revisionHex) {
    const sourceURL = fixtureSource(db, slug);
    const { id: dream } = await directRpc(
      "create",
      { slug, title, summary: "R1 fixture", category: "测试", source: sourceURL },
      "studio",
    );
    const dig = packageDigest(pkg);
    const signature = sign(
      null,
      Buffer.from(["ddh-program-v1", instance, dream, revisionHex, sourceURL, dig].join("\n")),
      builder.privateKey,
    );
    await directRpc("queue", { dream, revision: revisionHex }, "studio");
    await db.query(
      "insert into edition(dream_id,digest,version,revision,sdk,manifest,signature) values($1,$2,$3,$4,5,$5,$6)",
      [dream, dig, pkg.version, revisionHex, pkg, signature],
    );
    await db.query(
      "update build_job set status='verified',digest=$1 where dream_id=$2 and revision=$3",
      [dig, dream, revisionHex],
    );
    await directRpc("publish", { dream, digest: dig, policy: "compatible" }, "studio");
    return {
      dream,
      digest: dig,
      version: pkg.version,
      sdk: 5,
      protocolVersion: 5,
      hostSdkVersion: "0.5.1",
      manifestVersion: 1,
      source: pkg.defaultFrontend,
    };
  }

  // 1. SDK 4 dream fixture (`delete` + `fileDelete`).
  const sdk4Source = fixtureSource(db, "r1-book");
  const { id: sdk4Dream } = await directRpc(
    "create",
    { slug: "r1-book", title: "R1 书库", summary: "SDK4", category: "测试", source: sdk4Source },
    "studio",
  );
  const sdk4Manifest = {
    books: [{ author: "作者", title: "测试书" }],
    format: "daydream.library/1",
    sdk: 4,
    version: "1.0.0",
  };
  const sdk4Digest = hash(JSON.stringify(sdk4Manifest));
  const sdk4Rev = "1".repeat(40);
  const sdk4Sig = sign(
    null,
    Buffer.from(
      ["ddh-library-v1", instance, sdk4Dream, sdk4Rev, sdk4Source, sdk4Digest].join("\n"),
    ),
    builder.privateKey,
  );
  await directRpc("queue", { dream: sdk4Dream, revision: sdk4Rev }, "studio");
  await db.query(
    "insert into edition(dream_id,digest,version,revision,sdk,manifest,signature) values($1,$2,$3,$4,4,$5,$6)",
    [sdk4Dream, sdk4Digest, "1.0.0", sdk4Rev, sdk4Manifest, sdk4Sig],
  );
  await db.query("update build_job set status='verified',digest=$1 where dream_id=$2", [
    sdk4Digest,
    sdk4Dream,
  ]);
  await directRpc(
    "publish",
    { dream: sdk4Dream, digest: sdk4Digest, policy: "compatible" },
    "studio",
  );
  for (const cap of ["open", "read", "write", "fileUpload", "fileDelete"]) {
    await directRpc("grant", { dream: sdk4Dream, cap });
  }
  const sdk4Open = await directRpc("open", {
    dream: sdk4Dream,
    digest: sdk4Digest,
    version: "1.0.0",
    sdk: 4,
  });
  const sdk4Ctx = {
    dream: sdk4Dream,
    digest: sdk4Digest,
    version: "1.0.0",
    sdk: 4,
    epoch: sdk4Open.epoch,
  };

  // 2. SDK 5 payment + KV records dream fixture (`callFunction` payment + `records` kvDelete).
  const pointsPkg = JSON.parse(
    readFileSync(new URL("./examples/points/dream.json", import.meta.url), "utf8"),
  );
  const payPkg = structuredClone(pointsPkg);
  payPkg.version = "0.2.0";
  const wasm = checkModule();
  payPkg.layers.issuer.body = wasm.toString("base64url");
  payPkg.layers.issuer.sha256 = hash(wasm);
  const payActionName = "service.charge";
  payPkg.layers.main.allow = [payActionName];
  payPkg.resources = [{ ...pointsPkg.resources[0], id: "invoice", label: "账单", access: "owner" }];
  Object.assign(payPkg.actions[0], {
    name: payActionName,
    permission: payActionName,
    sideEffect: "payment",
    risk: "high",
    input: { test: "string" },
    output: { accepted: "boolean" },
    cloud: {
      operation: "connector",
      service: "test",
      target: connectors.endpoint,
      method: "POST",
      purpose: "验证付费云函数权限",
      categories: ["业务编号"],
      payers: ["creator", "traveler", "instance"],
      estimated: 100,
      ceiling: 10,
    },
  });
  const payCtx = await publishSdk5(payPkg, "r1-pay", "R1 付费与记录", "2".repeat(40));
  await directRpc("allowProgram", {
    dream: payCtx.dream,
    digest: payCtx.digest,
    allow: ["localCompute", "read", "write"],
  });
  payCtx.epoch = (await directRpc("open", payCtx)).epoch;
  const connTarget = {
    dream: payCtx.dream,
    digest: payCtx.digest,
    name: payActionName,
    actionVersion: 1,
  };
  const offered = await directRpc("offerConnector", { ...connTarget, revision: 0 }, "studio");
  await directRpc(
    "reviewConnector",
    { ...connTarget, decision: "approved", revision: offered.revision, limit: 60 },
    "admin",
  );
  await directRpc(
    "setServiceKey",
    { ...connTarget, payer: "creator", credential: connectors.credentials.creator, budget: 1000 },
    "studio",
  );

  // 3. SDK 5 network dream fixture (`weather`).
  const weatherPkg = JSON.parse(
    readFileSync(new URL("./examples/weather/dream.json", import.meta.url), "utf8"),
  );
  const weatherCtx = await publishSdk5(weatherPkg, "r1-weather", "R1 天气", "3".repeat(40));
  await directRpc("allowProgram", {
    dream: weatherCtx.dream,
    digest: weatherCtx.digest,
    allow: ["localCompute"],
  });
  weatherCtx.epoch = (await directRpc("open", weatherCtx)).epoch;

  // 4. SDK 5 notifications dream fixture (`reminder`).
  const reminderPkg = JSON.parse(
    readFileSync(new URL("./examples/reminder/dream.json", import.meta.url), "utf8"),
  );
  const reminderCtx = await publishSdk5(reminderPkg, "r1-reminder", "R1 提醒", "4".repeat(40));
  await directRpc("allowProgram", {
    dream: reminderCtx.dream,
    digest: reminderCtx.digest,
    allow: ["localCompute"],
  });
  reminderCtx.epoch = (await directRpc("open", reminderCtx)).epoch;
  await directRpc("notifications", {
    ...reminderCtx,
    op: "save",
    category: "timer",
    preference: {
      kinds: ["instant", "scheduled", "remote"],
      muted: false,
      from: 0,
      to: 0,
      utcOffset: 0,
      perHour: 60,
      senders: [],
    },
  });

  // 5. SDK 5 delegation dream fixtures (`conductor` -> `report` for `dreamInvoke`).
  const conductorPkg = JSON.parse(
    readFileSync(new URL("./examples/conductor/dream.json", import.meta.url), "utf8"),
  );
  const reportPkg = JSON.parse(
    readFileSync(new URL("./examples/report/dream.json", import.meta.url), "utf8"),
  );
  const conductorCtx = await publishSdk5(conductorPkg, "r1-conductor", "R1 调度", "5".repeat(40));
  const reportCtx = await publishSdk5(reportPkg, "r1-report", "R1 报表", "6".repeat(40));
  await directRpc("allowProgram", {
    dream: conductorCtx.dream,
    digest: conductorCtx.digest,
    allow: ["localCompute"],
  });
  await directRpc("allowProgram", {
    dream: reportCtx.dream,
    digest: reportCtx.digest,
    allow: ["localCompute"],
  });
  conductorCtx.epoch = (await directRpc("open", conductorCtx)).epoch;
  reportCtx.epoch = (await directRpc("open", reportCtx)).epoch;

  // 6. Studio dream fixture for `publish` + `studioData activate`.
  const studioSource = fixtureSource(db, "r1-studio");
  const { id: studioDream } = await directRpc(
    "create",
    {
      slug: "r1-studio",
      title: "R1 造梦测试",
      summary: "Studio publish + data activate",
      category: "测试",
      source: studioSource,
    },
    "studio",
  );
  let studioEditionSeq = 0;
  let currentStudioDigest = undefined;
  async function stageStudioEdition() {
    studioEditionSeq++;
    const man = {
      books: [{ author: "造梦者", title: `版本 ${studioEditionSeq}` }],
      format: "daydream.library/1",
      sdk: 4,
      version: `1.0.${studioEditionSeq}`,
    };
    const dig = hash(JSON.stringify(man));
    const rev = studioEditionSeq.toString(16).padStart(40, "a");
    const sig = sign(
      null,
      Buffer.from(["ddh-library-v1", instance, studioDream, rev, studioSource, dig].join("\n")),
      builder.privateKey,
    );
    await directRpc("queue", { dream: studioDream, revision: rev }, "studio");
    await db.query(
      "insert into edition(dream_id,digest,version,revision,sdk,manifest,signature) values($1,$2,$3,$4,4,$5,$6)",
      [studioDream, dig, man.version, rev, man, sig],
    );
    await db.query(
      "update build_job set status='verified',digest=$1 where dream_id=$2 and revision=$3",
      [dig, studioDream, rev],
    );
    return dig;
  }
  async function stageStudioDataImport(session) {
    const doc = Buffer.from(
      JSON.stringify({
        format: "daydream.source/1",
        schema: 1,
        records: [{ id: `row-${uuid()}`, data: { title: "导入测试", ok: true } }],
        files: [],
      }),
    );
    const begin = await session.rpc("studioData", {
      dream: studioDream,
      op: "begin",
      kind: "import",
      source: "r1-import",
      batch: uuid(),
      bytes: doc.length,
      sha256: hash(doc),
    });
    await session.rpc("studioData", {
      dream: studioDream,
      op: "upload",
      task: begin.id,
      offset: 0,
      chunk: doc.toString("base64"),
      sha256: hash(doc),
    });
    const prev = await session.rpc("studioData", {
      dream: studioDream,
      op: "preview",
      task: begin.id,
    });
    return { task: begin.id, plan: prev.plan };
  }

  // Exercise only the activation commit fence. Keep a real short-lived
  // shared writer until the one native activation is queued behind it.
  async function verifyStudioFence(session, activation) {
    const state = async (task) => (await db.query(
      "SELECT t.state, t.review IS NOT NULL AS reviewed, " +
        "(SELECT count(*)::int FROM studio_commit c WHERE c.dream=t.dream AND c.batch=t.batch) AS commits, " +
        "(SELECT count(*)::int FROM recovery_guard g WHERE g.source=t.id) AS guards " +
        "FROM studio_task t WHERE t.id=$1", [task],
    )).rows[0];
    const hold = async () => {
      await db.query("BEGIN");
      await db.query("SELECT pg_advisory_xact_lock_shared(208001)");
    };
    let pending, observed = false;
    try {
      await hold();
      pending = session.rpc("studioData", activation).then(
        (value) => ({ value }), (error) => ({ error }),
      );
      for (let i = 0; i < 150; i++) {
        const waiting = await db.query(
          "SELECT 1 FROM pg_locks WHERE locktype='advisory' AND mode='ExclusiveLock' " +
            "AND classid=0 AND objid=208001 AND objsubid=1 AND NOT granted " +
            "AND pg_backend_pid()=ANY(pg_blocking_pids(pid))",
        );
        if (waiting.rowCount) {
          observed = true;
          break;
        }
        await delay(10);
      }
    } finally {
      await db.query("ROLLBACK");
    }
    const { value, error } = await pending;
    if (error) throw error;
    assert.ok(observed, "activation did not wait for the short writer");
    assert.equal(value.applied, 1);
    assert.deepEqual(await state(activation.task),
      { state: "done", reviewed: false, commits: 1, guards: 1 });

    // A different import under sustained contention must stay reviewed,
    // with neither a commit nor a guard. No activation request is replayed.
    const busy = await stageStudioDataImport(session);
    const before = await state(busy.task);
    assert.deepEqual(before, { state: "ready", reviewed: true, commits: 0, guards: 0 });
    let busyMs;
    try {
      await hold();
      const start = performance.now();
      const refused = await session.rpc("studioData", {
        ...activation, task: busy.task, confirm: busy.plan,
      }, 409);
      busyMs = Math.round(performance.now() - start);
      assert.equal(refused.error, "DATA_WRITES_BUSY");
    } finally {
      await db.query("ROLLBACK");
    }
    assert.deepEqual(await state(busy.task), before);
    await session.rpc("studioData", { dream: studioDream, op: "cancel", task: busy.task });
    console.log("PASS studio activation waits for short writer, one commit, long writer rolls back", { busyMs });
  }

  // Real login through real `client.rs` (traveler/studio) + real `identity`!
  async function loginViaClient({
    product = "traveler",
    preset = "personal",
    cloudAllowed = [],
    scriptEnforced = false,
    providerFallback = false,
    native = false,
    loginTool = undefined,
    email = "alice@example.test",
    dropIdentityReceipt = false,
  }) {
    const clientPort = product === "studio" ? studioPort : travelerPort;
    const origin = product === "studio" ? studioOrigin : travelerOrigin;
    const loginHeaders = {
      origin,
      "x-daydream": "4",
      "content-type": "application/json",
    };
    if (native) loginHeaders["x-loopback-port"] = "54321";
    if (loginTool) {
      loginHeaders["x-hotel-login-tool"] = Buffer.from(JSON.stringify(loginTool)).toString(
        "base64url",
      );
    }
    const startRes = await rawHttp({
      port: clientPort,
      path: "/client/login?mode=external",
      method: "POST",
      headers: loginHeaders,
      body: JSON.stringify({ legal }),
    });
    assert.equal(startRes.status, 200, `login start failed: ${startRes.text}`);
    const pendingCookie = cookiePair(
      startRes.headers["set-cookie"],
      `__Host-ddh-${product}-pending=`,
    );
    assert(pendingCookie, "missing pending cookie");
    const ticketUrl = new URL(startRes.json().authorize);

    const launchRes = await rawHttp({
      port: identityPort,
      path: ticketUrl.pathname + ticketUrl.search,
      method: "GET",
      headers: { host: identityHost },
    });
    assert.equal(launchRes.status, 303, `identity launch failed: ${launchRes.text}`);
    const idCookie = cookiePair(launchRes.headers["set-cookie"], "__Host-ddh-identity=");
    assert(idCookie, "missing identity gate cookie");
    const authUrl = new URL(launchRes.headers.location);

    const getAuthRes = await rawHttp({
      port: identityPort,
      path: authUrl.pathname + authUrl.search,
      method: "GET",
      headers: { host: identityHost, cookie: idCookie },
    });
    assert.equal(getAuthRes.status, 200, `identity GET authorize failed: ${getAuthRes.status}`);

    let cbUrl;
    let privacyCookie;
    if (providerFallback) {
      // Simulate user clicking "其他验证方式" (`POST /auth/v1/hotel/provider`) and completing
      // upstream Rauthy OIDC auth directly through `identity.rs::forward()`.
      const switchRes = await rawHttp({
        port: identityPort,
        path: "/auth/v1/hotel/provider",
        method: "POST",
        headers: {
          host: identityHost,
          origin: identityOrigin,
          cookie: idCookie,
          "x-hotel-identity": "1",
        },
      });
      assert.equal(switchRes.status, 200, `hotel/provider switch failed: ${switchRes.text}`);
      assert.equal(switchRes.json().result, "provider");
      const provGet = await rawHttp({
        port: identityPort,
        path: authUrl.pathname + authUrl.search,
        method: "GET",
        headers: { host: identityHost, cookie: idCookie },
      });
      assert.equal(provGet.status, 200, `provider GET authorize failed: ${provGet.status}`);
      const provPost = await rawHttp({
        port: identityPort,
        path: "/auth/v1/oidc/authorize",
        method: "POST",
        headers: {
          host: identityHost,
          origin: identityOrigin,
          cookie: idCookie,
          "x-csrf-token": antiForgery,
          "content-type": "application/json",
        },
        body: JSON.stringify({ email, password: "valid-password", pow: "test-proof" }),
      });
      assert.equal(
        provPost.status,
        202,
        `provider POST authorize failed: ${provPost.status} ${provPost.text}`,
      );
      assert(provPost.headers.location, "provider fallback must redirect to client callback");
      cbUrl = new URL(provPost.headers.location);
    } else {
      const submitPayload = {
        email,
        password: "valid-password",
        pow: "test-proof",
        preset,
        cloudAllowed,
      };
      if (scriptEnforced) submitPayload.scriptEnforced = true;
      if (cloudAllowed.includes("cloudPrivacyRead")) submitPayload.cloudPrivacy = true;
      const postAuthRes = await rawHttp({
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
        body: JSON.stringify(submitPayload),
      });
      assert.equal(postAuthRes.status, 202, `identity POST authorize failed: ${postAuthRes.text}`);
      privacyCookie = cookiePair(postAuthRes.headers["set-cookie"], "__Host-ddh-privacy-");
      assert(privacyCookie, "missing privacy browser cookie from identity");
      cbUrl = new URL(postAuthRes.json().callback);
    }
    if (dropIdentityReceipt) {
      const handle = pendingCookie.split("=")[1];
      const retireRes = await rawHttp({
        port: identityPort,
        path: "/private/finish",
        method: "POST",
        headers: {
          "x-identity-key": identityKeys[product],
          "content-type": "application/json",
        },
        body: JSON.stringify({ handle }),
      });
      assert.ok(
        [200, 204].includes(retireRes.status),
        `pre-retire failed: ${retireRes.status} ${retireRes.text}`,
      );
    }

    const cbRes = await rawHttp({
      port: clientPort,
      path: `/client/callback${cbUrl.search}`,
      method: "GET",
      headers: { cookie: pendingCookie },
    });
    assert.equal(cbRes.status, 303, `client callback failed: ${cbRes.text}`);
    const sessionCookie = cookiePair(cbRes.headers["set-cookie"], `__Host-ddh-${product}-session=`);
    assert(sessionCookie, "missing session cookie");
    const visitGuard = cbRes.headers["x-hotel-visit"];
    const privacyGuard = cbRes.headers["x-hotel-privacy"];
    if (native && !dropIdentityReceipt) {
      assert(visitGuard, "native login with identity visit receipt must return x-hotel-visit");
      if (!providerFallback) {
        assert(privacyGuard, "native login with identity must return x-hotel-privacy");
      }
    }

    const state = { ctxToken: undefined };
    const baseHeaders = (stripNativeHeaders = false, extraHeaders = {}) => {
      const h = {
        origin,
        "x-daydream": "4",
        "content-type": "application/json",
        cookie: sessionCookie,
      };
      if (!native && state.ctxToken) h["x-daydream-context"] = state.ctxToken;
      if (native && !stripNativeHeaders) {
        if (visitGuard) h["x-hotel-visit"] = visitGuard;
        if (privacyGuard) h["x-hotel-privacy"] = privacyGuard;
      }
      return { ...h, ...extraHeaders };
    };

    async function rpc(command, data = {}, expectedStatus = 200, opts = {}) {
      const res = await rawHttp({
        port: clientPort,
        path: "/client/rpc",
        method: "POST",
        headers: baseHeaders(opts.stripNativeHeaders === true, opts.extraHeaders ?? {}),
        body: JSON.stringify({ command, data }),
      });
      const parsed = res.json();
      assert.ok(
        [expectedStatus].flat().includes(res.status),
        `[${product}/${preset}/native=${native}] ${command} expected ${expectedStatus}, got ${res.status}: ${res.text}`,
      );
      return parsed;
    }

    const me = await rpc("me", {});
    state.ctxToken = me.context;

    async function revokeOnManage(scope) {
      const opened = await rpc("openCloudManage", { kind: "login" }, 200);
      assert.equal(opened.state, "pending");
      const managePath = new URL(opened.url).pathname;
      const getRes = await rawHttp({
        port: identityPort,
        path: managePath,
        method: "GET",
        headers: {
          host: identityHost,
          cookie: privacyCookie,
          "sec-fetch-dest": "document",
        },
      });
      assert.equal(getRes.status, 200, `GET /_ddh/manage failed: ${getRes.status}`);
      const csrfMatch = getRes.text.match(/name="csrf" value="([^"]+)"/);
      assert(csrfMatch, "manage page missing CSRF token");
      const postRes = await rawHttp({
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
        body: new URLSearchParams({
          csrf: csrfMatch[1],
          op: "revoke_login",
          scope,
        }).toString(),
      });
      assert.equal(postRes.status, 200, `POST /_ddh/manage revoke failed: ${postRes.status}`);
      const checkRes = await rpc("checkManagePrompt", { prompt: opened.id }, 200);
      assert.equal(checkRes.state, "completed");
    }

    async function logout() {
      const res = await rawHttp({
        port: clientPort,
        path: "/client/logout",
        method: "POST",
        headers: baseHeaders(false),
      });
      assert.ok([200, 204].includes(res.status), `logout failed: ${res.status} ${res.text}`);
    }

    return { me, visitGuard, privacyGuard, rpc, revokeOnManage, logout };
  }

  // Helpers to prepare fresh state for each traveler action so we prove real execution (200 OK).
  async function writeSdk4Key(session, key) {
    const out = await session.rpc("write", {
      ...sdk4Ctx,
      key,
      value: { note: key },
      request: uuid(),
      revision: 0,
    });
    return out.result.revision;
  }
  async function uploadSdk4File(session) {
    const buf = Buffer.from(`r1-file-${uuid()}`);
    const reqId = uuid();
    const meta = {
      name: "r1.txt",
      bytes: buf.length,
      kind: "text/plain",
      checksum: hash(hash(buf)),
      request: reqId,
    };
    await session.rpc("consentUpload", { dream: sdk4Dream, ...meta });
    const began = await session.rpc("fileBegin", { ...sdk4Ctx, ...meta });
    await session.rpc("filePart", {
      ...sdk4Ctx,
      id: began.result.id,
      request: reqId,
      part: 0,
      sha256: hash(buf),
      data: buf.toString("base64"),
    });
    await session.rpc("fileCommit", { ...sdk4Ctx, id: began.result.id, request: reqId });
    return began.result.id;
  }
  async function setKvKey(session, key) {
    const out = await session.rpc("records", {
      ...payCtx,
      resource: "invoice",
      operation: {
        kind: "commit",
        request: uuid(),
        actions: [{ kind: "kvSet", key, value: "val" }],
      },
    });
    return out.changes[0].revision;
  }
  async function preparePayment(session) {
    const sel = { request: uuid(), input: { test: "r1" }, payer: "creator" };
    await session.rpc("allowFunction", {
      ...payCtx,
      ...connTarget,
      source: "main",
      ...sel,
      allow: true,
    });
    return sel;
  }
  async function refreshEpochs() {
    const ep = (await directRpc("open", sdk4Ctx)).epoch;
    for (const ctx of [sdk4Ctx, payCtx, weatherCtx, reminderCtx, conductorCtx, reportCtx]) {
      ctx.epoch = ep;
    }
  }
  const dreamInvokePayload = () => ({
    ...reportCtx,
    validationOnly: true,
    delegationProbe: {
      cap: "dreamInvoke",
      depth: 1,
      from: { ...conductorCtx, layer: "main" },
      origin: conductorCtx.dream,
      name: "report.show",
      version: 1,
    },
  });

  // =========================================================================
  // PHASE 1: Default `personal` preset (Web AND Native) + `temporary` + `incognito`
  //          with `cloudAllowed: []` MUST SUCCEED on all traveler & studio operations!
  // =========================================================================
  for (const native of [false, true]) {
    const s = await loginViaClient({
      product: "traveler",
      preset: "personal",
      cloudAllowed: [],
      native,
    });
    assert.equal(s.me.loginChoices.preset, "personal");
    assert.deepEqual(s.me.loginChoices.cloudAllowed, []);
    assert.equal(s.me.loginChoices.cloudPrivacy, false);

    // 1. SDK 4 delete
    const delKey = `note-${uuid()}`;
    const rev = await writeSdk4Key(s, delKey);
    await s.rpc("delete", { ...sdk4Ctx, key: delKey, revision: rev, request: uuid() });

    // 2. SDK 4 fileDelete
    const fid = await uploadSdk4File(s);
    await s.rpc("fileDelete", { ...sdk4Ctx, id: fid, request: uuid() });

    // 3. SDK 5 records kvDelete
    const kvKey = `kv-${uuid()}`;
    const kvRev = await setKvKey(s, kvKey);
    await s.rpc("records", {
      ...payCtx,
      resource: "invoice",
      operation: {
        kind: "commit",
        request: uuid(),
        actions: [{ kind: "kvDelete", key: kvKey, revision: kvRev }],
      },
    });

    // 4. SDK 5 network acquire (non-status)
    const netStatus = await s.rpc("network", {
      ...weatherCtx,
      service: "forecast",
      provider: "developer",
      op: "status",
    });
    const acquired = await s.rpc("network", {
      ...weatherCtx,
      service: "forecast",
      provider: "developer",
      op: "acquire",
      approval: netStatus.approval,
    });
    assert(acquired.lease, "personal preset network acquire must return lease");
    await s.rpc("releaseNetwork", { lease: acquired.lease });

    // 5. SDK 5 notifications send
    await s.rpc("pushDevice", { op: "bind", channel: "hotel" });
    const sent = await s.rpc("notifications", {
      ...reminderCtx,
      op: "send",
      kind: "instant",
      category: "timer",
      request: uuid(),
    });
    assert.equal(sent.authorized, true);

    // 6. SDK 5 dreamInvoke
    const inv = await s.rpc("check", dreamInvokePayload());
    assert.equal(inv.result.allowed, true);

    // 7. SDK 5 callFunction (payment, integer actionVersion)
    const paySel = await preparePayment(s);
    const paid = await s.rpc("callFunction", {
      ...payCtx,
      ...connTarget,
      source: "main",
      ...paySel,
    });
    assert.equal(paid.billing.payer, "creator");
    assert.equal(paid.billing.cost, 10);

    // 8. Forged automation markers (`pairedReader` or `x-hotel-automation`) on `personal`
    //    session MUST STILL FAIL CLOSED with 403 LOGIN_PERMISSION_DENIED!
    const forgedAuto = await s.rpc("check", { ...dreamInvokePayload(), interactive: true }, 403, {
      extraHeaders: { "x-hotel-automation": "1" },
    });
    assert.equal(forgedAuto.error, "LOGIN_PERMISSION_DENIED");
    const forgedPair = await s.rpc(
      "delete",
      {
        ...sdk4Ctx,
        key: delKey,
        revision: rev,
        request: uuid(),
        pairedReader: { pair: uuid(), name: "Bot" },
        interactive: true,
      },
      403,
    );
    assert.equal(forgedPair.error, "LOGIN_PERMISSION_DENIED");
    await s.logout();
  }
  console.log(
    "R1 Phase 1a OK: personal preset (Web + Native, cloudAllowed=[]) succeeds on delete, fileDelete, records kvDelete, network, notifications send, dreamInvoke, callFunction(payment)",
  );

  // Keep the original Web cases and exercise the native client route too.
  for (const native of [false, true]) {
    for (const [preset, cloudAllowed] of [
      ["temporary", []],
      ["incognito", []],
      ["custom", ["cloudPrivacyRead"]],
    ]) {
      const s = await loginViaClient({ product: "traveler", preset, cloudAllowed, native });
      assert.equal(s.me.loginChoices.preset, preset);
      assert.deepEqual(s.me.loginChoices.cloudAllowed, cloudAllowed);
      const kvKey = `kv-${preset}-${uuid()}`;
      const kvRev = await setKvKey(s, kvKey);
      await s.rpc("records", {
        ...payCtx,
        resource: "invoice",
        operation: {
          kind: "commit",
          request: uuid(),
          actions: [{ kind: "kvDelete", key: kvKey, revision: kvRev }],
        },
      });
      const inv = await s.rpc("check", dreamInvokePayload());
      assert.equal(inv.result.allowed, true);
      await s.logout();
    }
    console.log("PASS human presets: temporary, incognito, custom", native ? "Native" : "Web");
  }
  console.log(
    "R1 Phase 1b OK: temporary, incognito, and human custom presets succeed without false 403",
  );

  // Studio `personal` preset (Web AND Native, cloudAllowed=[]) succeeds on `publish` + `studioData activate`!
  for (const native of [false, true]) {
    const st = await loginViaClient({
      product: "studio",
      preset: "personal",
      cloudAllowed: [],
      native,
    });
    assert.equal(st.me.loginChoices.preset, "personal");
    assert.deepEqual(st.me.loginChoices.cloudAllowed, []);
    const dig = await stageStudioEdition();
    await st.rpc("publish", {
      dream: studioDream,
      digest: dig,
      ...(currentStudioDigest ? { base: currentStudioDigest } : {}),
      policy: "compatible",
    });
    currentStudioDigest = dig;
    const staged = await stageStudioDataImport(st);
    const activation = {
      dream: studioDream,
      op: "activate",
      task: staged.task,
      confirm: staged.plan,
      confirmDream: studioDream,
    };
    if (native) await verifyStudioFence(st, activation);
    else await st.rpc("studioData", activation);
    await refreshEpochs();
    // Automation header on personal Studio session still fails closed!
    const deniedAuto = await st.rpc(
      "publish",
      {
        dream: studioDream,
        digest: dig,
        base: currentStudioDigest,
        policy: "compatible",
        interactive: true,
      },
      403,
      { extraHeaders: { "x-hotel-automation": "1" } },
    );
    assert.equal(deniedAuto.error, "LOGIN_PERMISSION_DENIED");
    await st.logout();
  }
  console.log(
    "R1 Phase 1c OK: Studio personal preset (Web + Native, cloudAllowed=[]) succeeds on publish & studioData activate",
  );

  // =========================================================================
  // PHASE 2: `script` preset (Web & Native) — fail-closed without pre-approval,
  //          selective grant, `/_ddh/manage` revocation, stripped native headers,
  //          and forged `interactive: true`!
  // =========================================================================
  for (const native of [false, true]) {
    const sc = await loginViaClient({
      product: "traveler",
      preset: "script",
      cloudAllowed: [],
      native,
    });
    assert.equal(sc.me.loginChoices.preset, "script");
    assert.deepEqual(sc.me.loginChoices.cloudAllowed, []);

    const k = `sc-${uuid()}`;
    const r = await writeSdk4Key(sc, k);
    const f = await uploadSdk4File(sc);
    const kv = `sckv-${uuid()}`;
    const kvRev = await setKvKey(sc, kv);
    const netSt = await sc.rpc("network", {
      ...weatherCtx,
      service: "forecast",
      provider: "developer",
      op: "status",
    });
    const paySel = await preparePayment(sc);

    // Every high-risk op MUST fail closed with 403 LOGIN_PERMISSION_DENIED even with forged `interactive: true`
    // AND when stripping native headers!
    for (const stripNativeHeaders of native ? [false, true] : [false]) {
      const opts = { stripNativeHeaders };
      assert.equal(
        (
          await sc.rpc(
            "delete",
            { ...sdk4Ctx, key: k, revision: r, request: uuid(), interactive: true },
            403,
            opts,
          )
        ).error,
        "LOGIN_PERMISSION_DENIED",
      );
      assert.equal(
        (
          await sc.rpc(
            "fileDelete",
            { ...sdk4Ctx, id: f, request: uuid(), interactive: true },
            403,
            opts,
          )
        ).error,
        "LOGIN_PERMISSION_DENIED",
      );
      assert.equal(
        (
          await sc.rpc(
            "records",
            {
              ...payCtx,
              resource: "invoice",
              interactive: true,
              operation: {
                kind: "commit",
                request: uuid(),
                actions: [{ kind: "kvDelete", key: kv, revision: kvRev }],
              },
            },
            403,
            opts,
          )
        ).error,
        "LOGIN_PERMISSION_DENIED",
      );
      assert.equal(
        (
          await sc.rpc(
            "network",
            {
              ...weatherCtx,
              service: "forecast",
              provider: "developer",
              op: "acquire",
              approval: netSt.approval,
              interactive: true,
            },
            403,
            opts,
          )
        ).error,
        "LOGIN_PERMISSION_DENIED",
      );
      assert.equal(
        (
          await sc.rpc(
            "notifications",
            {
              ...reminderCtx,
              op: "send",
              kind: "instant",
              category: "timer",
              request: uuid(),
              interactive: true,
            },
            403,
            opts,
          )
        ).error,
        "LOGIN_PERMISSION_DENIED",
      );
      assert.equal(
        (await sc.rpc("check", { ...dreamInvokePayload(), interactive: true }, 403, opts)).error,
        "LOGIN_PERMISSION_DENIED",
      );
      assert.equal(
        (
          await sc.rpc(
            "callFunction",
            { ...payCtx, ...connTarget, source: "main", ...paySel, interactive: true },
            403,
            opts,
          )
        ).error,
        "LOGIN_PERMISSION_DENIED",
      );
    }
    await sc.logout();
  }

  // Native `script` with all 4 traveler permissions granted -> succeeds WITH headers,
  // FAILS CLOSED with stripped native headers, FAILS CLOSED after `/_ddh/manage` revocation!
  {
    const scGranted = await loginViaClient({
      product: "traveler",
      preset: "script",
      cloudAllowed: ["payment", "destructiveDelete", "outboundSend", "crossDreamDelegation"],
      native: true,
    });
    assert.equal(scGranted.me.loginChoices.preset, "script");
    assert.deepEqual(scGranted.me.loginChoices.cloudAllowed.sort(), [
      "crossDreamDelegation",
      "destructiveDelete",
      "outboundSend",
      "payment",
    ]);

    const kvOk = `scok-${uuid()}`;
    const kvOkRev = await setKvKey(scGranted, kvOk);
    await scGranted.rpc("records", {
      ...payCtx,
      resource: "invoice",
      operation: {
        kind: "commit",
        request: uuid(),
        actions: [{ kind: "kvDelete", key: kvOk, revision: kvOkRev }],
      },
    });
    const paySel1 = await preparePayment(scGranted);
    assert.equal(
      (
        await scGranted.rpc("callFunction", {
          ...payCtx,
          ...connTarget,
          source: "main",
          ...paySel1,
        })
      ).billing.cost,
      10,
    );
    assert.equal((await scGranted.rpc("check", dreamInvokePayload())).result.allowed, true);
    assert.equal(
      (
        await scGranted.rpc("notifications", {
          ...reminderCtx,
          op: "send",
          kind: "instant",
          category: "timer",
          request: uuid(),
        })
      ).authorized,
      true,
    );

    // Stripping native headers on granted `script` session MUST fail closed (NOT bypass!).
    const paySel2 = await preparePayment(scGranted);
    assert.equal(
      (
        await scGranted.rpc(
          "callFunction",
          { ...payCtx, ...connTarget, source: "main", ...paySel2, interactive: true },
          403,
          { stripNativeHeaders: true },
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    assert.equal(
      (
        await scGranted.rpc("check", { ...dreamInvokePayload(), interactive: true }, 403, {
          stripNativeHeaders: true,
        })
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );

    // Single-permission revocation via real `/_ddh/manage/{id}`: revoke `outboundSend` only!
    await scGranted.revokeOnManage("outboundSend");
    assert.equal(
      (
        await scGranted.rpc(
          "notifications",
          { ...reminderCtx, op: "send", kind: "instant", category: "timer", request: uuid() },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    // `crossDreamDelegation` is still active until revoked!
    assert.equal((await scGranted.rpc("check", dreamInvokePayload())).result.allowed, true);

    // Revoke ALL via real `/_ddh/manage/{id}` -> every remaining permission now fails closed!
    await scGranted.revokeOnManage("all");
    assert.equal(
      (await scGranted.rpc("check", dreamInvokePayload(), 403)).error,
      "LOGIN_PERMISSION_DENIED",
    );
    assert.equal(
      (
        await scGranted.rpc(
          "callFunction",
          { ...payCtx, ...connTarget, source: "main", ...paySel2 },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    const kvRevoked = `screv-${uuid()}`;
    const kvRevokedRev = await setKvKey(scGranted, kvRevoked);
    assert.equal(
      (
        await scGranted.rpc(
          "records",
          {
            ...payCtx,
            resource: "invoice",
            operation: {
              kind: "commit",
              request: uuid(),
              actions: [{ kind: "kvDelete", key: kvRevoked, revision: kvRevokedRev }],
            },
          },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    await scGranted.logout();
  }
  console.log(
    "R1 Phase 2a OK: Traveler script preset fail-closed, selective grant, stripped headers, forged interactive:true, and /_ddh/manage revocation verified",
  );

  // Studio `script` preset: denied when empty, allowed when granted `studioPublish`,
  // fails closed when native headers stripped or after `/_ddh/manage` revocation!
  {
    const stDenied = await loginViaClient({
      product: "studio",
      preset: "script",
      cloudAllowed: [],
      native: true,
    });
    const dig1 = await stageStudioEdition();
    const imp1 = await stageStudioDataImport(stDenied);
    for (const stripNativeHeaders of [false, true]) {
      assert.equal(
        (
          await stDenied.rpc(
            "publish",
            {
              dream: studioDream,
              digest: dig1,
              base: currentStudioDigest,
              policy: "compatible",
              interactive: true,
            },
            403,
            { stripNativeHeaders },
          )
        ).error,
        "LOGIN_PERMISSION_DENIED",
      );
      assert.equal(
        (
          await stDenied.rpc(
            "studioData",
            {
              dream: studioDream,
              op: "activate",
              task: imp1.task,
              confirm: imp1.plan,
              confirmDream: studioDream,
              interactive: true,
            },
            403,
            { stripNativeHeaders },
          )
        ).error,
        "LOGIN_PERMISSION_DENIED",
      );
    }

    const stGranted = await loginViaClient({
      product: "studio",
      preset: "script",
      cloudAllowed: ["studioPublish"],
      native: true,
    });
    const dig2 = await stageStudioEdition();
    await stGranted.rpc("publish", {
      dream: studioDream,
      digest: dig2,
      base: currentStudioDigest,
      policy: "compatible",
    });
    currentStudioDigest = dig2;
    const imp2 = await stageStudioDataImport(stGranted);
    // Stripped native headers fail closed even though `studioPublish` was granted!
    assert.equal(
      (
        await stGranted.rpc(
          "studioData",
          {
            dream: studioDream,
            op: "activate",
            task: imp2.task,
            confirm: imp2.plan,
            confirmDream: studioDream,
            interactive: true,
          },
          403,
          { stripNativeHeaders: true },
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    // With native headers, succeeds!
    await stGranted.rpc("studioData", {
      dream: studioDream,
      op: "activate",
      task: imp2.task,
      confirm: imp2.plan,
      confirmDream: studioDream,
    });
    await refreshEpochs();
    // Revoke `studioPublish` on `/_ddh/manage/{id}` -> fails closed!
    await stGranted.revokeOnManage("studioPublish");
    const dig3 = await stageStudioEdition();
    assert.equal(
      (
        await stGranted.rpc(
          "publish",
          {
            dream: studioDream,
            digest: dig3,
            base: currentStudioDigest,
            policy: "compatible",
            interactive: true,
          },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    const imp3 = await stageStudioDataImport(stGranted);
    assert.equal(
      (
        await stGranted.rpc(
          "studioData",
          {
            dream: studioDream,
            op: "activate",
            task: imp3.task,
            confirm: imp3.plan,
            confirmDream: studioDream,
            interactive: true,
          },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    await stDenied.logout();
    await stGranted.logout();
  }
  console.log(
    "R1 Phase 2b OK: Studio script preset fail-closed, studioPublish grant, stripped headers, and /_ddh/manage revocation verified",
  );

  // =========================================================================
  // PHASE 2c: `script` + checkbox customization (`access.js` submits
  //           `preset: "custom", scriptEnforced: true`) MUST keep unchecked
  //           capabilities fail-closed AND enforce `/_ddh/manage` revocation!
  // =========================================================================
  {
    const scCustom = await loginViaClient({
      product: "traveler",
      preset: "custom",
      scriptEnforced: true,
      cloudAllowed: ["payment"],
      native: true,
    });
    assert.equal(scCustom.me.loginChoices.preset, "custom");
    assert.deepEqual(scCustom.me.loginChoices.cloudAllowed, ["payment"]);

    // Granted `payment` succeeds WITH native headers
    const paySel1 = await preparePayment(scCustom);
    assert.equal(
      (
        await scCustom.rpc("callFunction", {
          ...payCtx,
          ...connTarget,
          source: "main",
          ...paySel1,
        })
      ).billing.cost,
      10,
    );
    // Stripped native headers fail closed even on granted `payment`
    const paySel2 = await preparePayment(scCustom);
    assert.equal(
      (
        await scCustom.rpc(
          "callFunction",
          { ...payCtx, ...connTarget, source: "main", ...paySel2, interactive: true },
          403,
          { stripNativeHeaders: true },
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    // All unchecked high-risk ops MUST fail closed (`403 LOGIN_PERMISSION_DENIED`)!
    const ck = `scc-${uuid()}`;
    const cr = await writeSdk4Key(scCustom, ck);
    const cf = await uploadSdk4File(scCustom);
    const ckv = `scckv-${uuid()}`;
    const ckvRev = await setKvKey(scCustom, ckv);
    const cNet = await scCustom.rpc("network", {
      ...weatherCtx,
      service: "forecast",
      provider: "developer",
      op: "status",
    });
    assert.equal(
      (
        await scCustom.rpc(
          "delete",
          { ...sdk4Ctx, key: ck, revision: cr, request: uuid(), interactive: true },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    assert.equal(
      (
        await scCustom.rpc(
          "fileDelete",
          { ...sdk4Ctx, id: cf, request: uuid(), interactive: true },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    assert.equal(
      (
        await scCustom.rpc(
          "records",
          {
            ...payCtx,
            resource: "invoice",
            interactive: true,
            operation: {
              kind: "commit",
              request: uuid(),
              actions: [{ kind: "kvDelete", key: ckv, revision: ckvRev }],
            },
          },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    assert.equal(
      (
        await scCustom.rpc(
          "network",
          {
            ...weatherCtx,
            service: "forecast",
            provider: "developer",
            op: "acquire",
            approval: cNet.approval,
            interactive: true,
          },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    assert.equal(
      (
        await scCustom.rpc(
          "notifications",
          {
            ...reminderCtx,
            op: "send",
            kind: "instant",
            category: "timer",
            request: uuid(),
            interactive: true,
          },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    assert.equal(
      (await scCustom.rpc("check", { ...dreamInvokePayload(), interactive: true }, 403)).error,
      "LOGIN_PERMISSION_DENIED",
    );
    // Revoking `payment` on `/_ddh/manage/{id}` MUST turn `payment` into `403 LOGIN_PERMISSION_DENIED`!
    await scCustom.revokeOnManage("payment");
    assert.equal(
      (
        await scCustom.rpc(
          "callFunction",
          { ...payCtx, ...connTarget, source: "main", ...paySel2, interactive: true },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );

    // Studio `script` + checkbox customization (`preset: "custom", scriptEnforced: true`)
    const stCustom = await loginViaClient({
      product: "studio",
      preset: "custom",
      scriptEnforced: true,
      cloudAllowed: ["studioPublish"],
      native: true,
    });
    const digC1 = await stageStudioEdition();
    await stCustom.rpc("publish", {
      dream: studioDream,
      digest: digC1,
      base: currentStudioDigest,
      policy: "compatible",
    });
    currentStudioDigest = digC1;
    await stCustom.revokeOnManage("studioPublish");
    const digC2 = await stageStudioEdition();
    assert.equal(
      (
        await stCustom.rpc(
          "publish",
          {
            dream: studioDream,
            digest: digC2,
            base: currentStudioDigest,
            policy: "compatible",
            interactive: true,
          },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    await scCustom.logout();
    await stCustom.logout();
  }
  console.log(
    "R1 Phase 2c OK: script + checkbox customization (preset=custom, scriptEnforced=true) keeps unchecked caps fail-closed and enforces /_ddh/manage revocation",
  );

  // =========================================================================
  // PHASE 2d: Human `custom` (`scriptEnforced: false`) with pre-granted `payment`:
  //           explicitly revoking `payment` on `/_ddh/manage` MUST stay denied (403)!
  // =========================================================================
  {
    const hc = await loginViaClient({
      product: "traveler",
      preset: "custom",
      scriptEnforced: false,
      cloudAllowed: ["payment"],
      native: false,
    });
    const paySelBefore = await preparePayment(hc);
    assert.equal(
      (
        await hc.rpc("callFunction", {
          ...payCtx,
          ...connTarget,
          source: "main",
          ...paySelBefore,
        })
      ).billing.cost,
      10,
    );
    await hc.revokeOnManage("payment");
    const paySelAfter = await preparePayment(hc);
    assert.equal(
      (
        await hc.rpc(
          "callFunction",
          { ...payCtx, ...connTarget, source: "main", ...paySelAfter, interactive: true },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    await hc.logout();
  }
  console.log(
    "R1 Phase 2d OK: Human custom pre-granted payment stays denied (403) after /_ddh/manage revocation",
  );

  // =========================================================================
  // PHASE 3: Native login-bound AI/automation tool (`x-hotel-login-tool`)
  //          EVEN under `personal` preset fails closed unless pre-approved!
  // =========================================================================
  {
    const toolProof = randomBytes(32).toString("base64url");
    const loginTool = {
      pair: uuid(),
      name: "Headless Agent",
      commitment: createHash("sha256").update(toolProof).digest("base64url"),
    };
    const toolSession = await loginViaClient({
      product: "traveler",
      preset: "personal",
      cloudAllowed: [],
      native: true,
      loginTool,
    });
    const k = `tool-${uuid()}`;
    const r = await writeSdk4Key(toolSession, k);
    const paySel = await preparePayment(toolSession);
    for (const stripNativeHeaders of [false, true]) {
      const opts = { stripNativeHeaders };
      assert.equal(
        (
          await toolSession.rpc(
            "delete",
            { ...sdk4Ctx, key: k, revision: r, request: uuid(), interactive: true },
            403,
            opts,
          )
        ).error,
        "LOGIN_PERMISSION_DENIED",
      );
      assert.equal(
        (await toolSession.rpc("check", { ...dreamInvokePayload(), interactive: true }, 403, opts))
          .error,
        "LOGIN_PERMISSION_DENIED",
      );
      assert.equal(
        (
          await toolSession.rpc(
            "callFunction",
            { ...payCtx, ...connTarget, source: "main", ...paySel, interactive: true },
            403,
            opts,
          )
        ).error,
        "LOGIN_PERMISSION_DENIED",
      );
      assert.equal(
        (
          await toolSession.rpc(
            "notifications",
            {
              ...reminderCtx,
              op: "send",
              kind: "instant",
              category: "timer",
              request: uuid(),
              interactive: true,
            },
            403,
            opts,
          )
        ).error,
        "LOGIN_PERMISSION_DENIED",
      );
    }
    await toolSession.logout();
  }
  console.log(
    "R1 Phase 3 OK: Native x-hotel-login-tool bound session fails closed even under personal preset, stripped headers, and forged interactive:true",
  );

  // =========================================================================
  // PHASE 4: Adversarial fail-closed checks:
  //          (a) Missing/unverified identity visit receipt on callback fails closed
  //          (b) Tampered `x-hotel-visit` header on native `personal` fails closed
  //          (c) Direct `/v2` proxy envelope omitting `visitEnforced` fails closed
  // =========================================================================
  {
    const tr = await loginViaClient({
      product: "traveler",
      preset: "script",
      cloudAllowed: ["destructiveDelete", "payment", "outboundSend", "crossDreamDelegation"],
      native: true,
      dropIdentityReceipt: true,
    });
    assert.equal(tr.visitGuard, undefined, "dropped receipt must not emit x-hotel-visit");
    const k = `drop-${uuid()}`;
    const r = await writeSdk4Key(tr, k);
    const paySel = await preparePayment(tr);
    assert.equal(
      (
        await tr.rpc(
          "delete",
          { ...sdk4Ctx, key: k, revision: r, request: uuid(), interactive: true },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    assert.equal(
      (await tr.rpc("check", { ...dreamInvokePayload(), interactive: true }, 403)).error,
      "LOGIN_PERMISSION_DENIED",
    );
    assert.equal(
      (
        await tr.rpc(
          "callFunction",
          { ...payCtx, ...connTarget, source: "main", ...paySel, interactive: true },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    assert.equal(
      (
        await tr.rpc(
          "notifications",
          {
            ...reminderCtx,
            op: "send",
            kind: "instant",
            category: "timer",
            request: uuid(),
            interactive: true,
          },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );

    const st = await loginViaClient({
      product: "studio",
      preset: "script",
      cloudAllowed: ["studioPublish"],
      native: true,
      dropIdentityReceipt: true,
    });
    assert.equal(st.visitGuard, undefined, "studio dropped receipt must not emit x-hotel-visit");
    const dig = await stageStudioEdition();
    assert.equal(
      (
        await st.rpc(
          "publish",
          {
            dream: studioDream,
            digest: dig,
            base: currentStudioDigest,
            policy: "compatible",
            interactive: true,
          },
          403,
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );

    // (b) Tampered `x-hotel-visit` header on native `personal` fails closed!
    const trHuman = await loginViaClient({
      product: "traveler",
      preset: "personal",
      cloudAllowed: [],
      native: true,
    });
    const tk = `tamp-${uuid()}`;
    const trRev = await writeSdk4Key(trHuman, tk);
    assert.equal(
      (
        await trHuman.rpc(
          "delete",
          { ...sdk4Ctx, key: tk, revision: trRev, request: uuid(), interactive: true },
          403,
          { extraHeaders: { "x-hotel-visit": "forged-visit-guard" } },
        )
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );
    assert.equal(
      (
        await trHuman.rpc("check", { ...dreamInvokePayload(), interactive: true }, 403, {
          extraHeaders: { "x-hotel-visit": "forged-visit-guard" },
        })
      ).error,
      "LOGIN_PERMISSION_DENIED",
    );

    // (c) Direct `/v2` envelope with `fromClientProxy: true, visitRequired: true` omitting
    //     `visitEnforced` (with forged `data.interactive: true`) fails closed!
    const missingProvRes = await fetch(`${hotelBase}/v2`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-hotel-key": hotelKeys.traveler },
      body: JSON.stringify({
        subject: "alice",
        authenticated: Math.floor(Date.now() / 1000),
        visitExpires: Math.floor(Date.now() / 1000) + 3600,
        fromClientProxy: true,
        visitRequired: true,
        command: "check",
        data: { ...dreamInvokePayload(), interactive: true },
        product: "traveler",
        instance,
      }),
    });
    assert.equal(missingProvRes.status, 403);
    assert.equal((await missingProvRes.json()).error, "LOGIN_PERMISSION_DENIED");
    await tr.logout();
    await st.logout();
    await trHuman.logout();
  }
  console.log(
    "R1 Phase 4 OK: Dropped identity receipt, tampered x-hotel-visit, and omitted provenance all fail closed (403 LOGIN_PERMISSION_DENIED)",
  );

  // =========================================================================
  // PHASE 5: `POST /auth/v1/hotel/provider` fallback (and `IDENTITY_UI=provider` path
  //          via `identity.rs::forward()`): ordinary interactive human MUST succeed,
  //          while tool-bound and dropped `/private/finish` STILL fail closed (403)!
  // =========================================================================
  {
    for (const native of [false, true]) {
      const pf = await loginViaClient({
        product: "traveler",
        providerFallback: true,
        native,
      });
      assert.equal(pf.me.loginChoices.preset, "personal");
      const pk = `pf-${uuid()}`;
      const pr = await writeSdk4Key(pf, pk);
      await pf.rpc("delete", { ...sdk4Ctx, key: pk, revision: pr, request: uuid() });
      const pkv = `pfkv-${uuid()}`;
      const pkvRev = await setKvKey(pf, pkv);
      await pf.rpc("records", {
        ...payCtx,
        resource: "invoice",
        operation: {
          kind: "commit",
          request: uuid(),
          actions: [{ kind: "kvDelete", key: pkv, revision: pkvRev }],
        },
      });
      assert.equal((await pf.rpc("check", dreamInvokePayload())).result.allowed, true);
      const pfPay = await preparePayment(pf);
      assert.equal(
        (
          await pf.rpc("callFunction", {
            ...payCtx,
            ...connTarget,
            source: "main",
            ...pfPay,
          })
        ).billing.cost,
        10,
      );
      await pf.logout();
    }

    const stPf = await loginViaClient({
      product: "studio",
      providerFallback: true,
      native: false,
    });
    const digPf = await stageStudioEdition();
    await stPf.rpc("publish", {
      dream: studioDream,
      digest: digPf,
      base: currentStudioDigest,
      policy: "compatible",
    });
    currentStudioDigest = digPf;

    // Provider fallback with native `x-hotel-login-tool` MUST still fail closed!
    const pfToolProof = randomBytes(32).toString("base64url");
    const pfTool = await loginViaClient({
      product: "traveler",
      providerFallback: true,
      native: true,
      loginTool: {
        pair: uuid(),
        name: "Provider Fallback Agent",
        commitment: createHash("sha256").update(pfToolProof).digest("base64url"),
      },
    });
    assert.equal(
      (await pfTool.rpc("check", { ...dreamInvokePayload(), interactive: true }, 403)).error,
      "LOGIN_PERMISSION_DENIED",
    );

    // Provider fallback with dropped `/private/finish` receipt MUST still fail closed!
    const pfDrop = await loginViaClient({
      product: "traveler",
      providerFallback: true,
      native: true,
      dropIdentityReceipt: true,
    });
    assert.equal(pfDrop.visitGuard, undefined);
    assert.equal(
      (await pfDrop.rpc("check", { ...dreamInvokePayload(), interactive: true }, 403)).error,
      "LOGIN_PERMISSION_DENIED",
    );
    await stPf.logout();
    await pfTool.logout();
    await pfDrop.logout();
  }
  console.log(
    "R1 Phase 5 OK: hotel/provider fallback succeeds for ordinary human (Traveler + Studio) while tool-bound & dropped receipt fail closed",
  );
  console.log("R1 ALL PRESET & PROVENANCE E2E CHECKS PASSED!");
}

try {
  await runSuite();
} finally {
  registry.close();
  connectors.close();
  for (const child of children.reverse()) {
    if (child.exitCode === null) {
      child.kill();
      await once(child, "exit").catch(() => {});
    }
  }
  oidcServer.closeAllConnections();
  oidcServer.close();
  await db.end().catch(() => {});
  rmSync(root, { recursive: true, force: true });
}
