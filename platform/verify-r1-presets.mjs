// End-to-end PostgreSQL test of both client transports, the identity
// gateway and the hotel. Initial choices never replace normal business
// grants, the local module, an authenticated login, or personal approval.
import { confirmWeb } from "./checks/web-confirm.mjs";
import { callback, operation, unpack } from "./checks/native-interaction.mjs";
import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import {
  createHash,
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
import pg from "pg";
import { testPort } from "./transfer/test-port.mjs";
import { prepareConnectors } from "./verify-functions.mjs";
import { agreement, readyAccounts, verifyLegal } from "./verify-legal.mjs";
import { fixtureSource, sourceFixture } from "./checks/verify-source.mjs";
import { attachBusiness, businessLayer, notebookRoutes } from "./checks/business.mjs";
import { currentProgram, stageProgram } from "./checks/program-fixture.mjs";

const dbUrl = process.env.TEST_DATABASE_URL;
assert(
  /^postgres(?:ql)?:\/\/[^/]+@127\.0\.0\.1:\d+\/daydream_test$/.test(dbUrl ?? ""),
  "TEST_DATABASE_URL must target local daydream_test",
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
      const bytes = Buffer.concat(chunks);
      const text = bytes.toString("utf8");
      resolveReq({
        status: res.statusCode,
        headers: res.headers,
        bytes,
        text,
        json: () => (text ? JSON.parse(text) : {}),
      });
    });
    req.on("error", rejectReq);
    req.end(body);
  });
}

async function nativePage(port, origin, route, credentials, path, options) {
  const outer = await rawHttp({
    port, path: route, ...operation(origin, credentials, path, options),
  });
  const result = await unpack(new Response(outer.bytes, { status: outer.status, headers: outer.headers }));
  return {
    ...result,
    headers: { ...Object.fromEntries(result.headers), "set-cookie": result.headers.getSetCookie() },
  };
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
      HOTEL_INITIAL_LOGIN_MODES: "external,internal",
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
      WEB_CAPABILITIES: "dreams,localCompute,localState,records,functions,mediaPlayback,notifications,network,backgroundRun,privacy,devices,studio,admin,files,fileUpload,delegation,clipboard,location,camera,microphone",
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
      WEB_CAPABILITIES: "dreams,localCompute,localState,records,functions,mediaPlayback,notifications,network,backgroundRun,privacy,devices,studio,admin,files,fileUpload,delegation,clipboard,location,camera,microphone",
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
  const terms = await directRpc("legalRead");
  assert.deepEqual(agreement(terms.snapshot), legal);
  assert.equal(terms.state.accepted, true);
  console.log("R1 Phase terms OK: current hotel terms, stale agreements and withdrawal");

  // Enable required SDK policies for network, notifications, delegation, and cloud compute.
  let { revision: policyRev } = await directRpc("sdkPolicy", {}, "admin");
  for (const cap of [
    "cloudCompute",
    "netRequest",
    "netPublic",
    "notifyInstant",
    "notifyScheduled",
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
    const ctx = await stageProgram(
      { rpc: directRpc, db, instance, builder },
      { dream, source: sourceURL, revision: revisionHex, pkg },
    );
    await directRpc("publish", { dream, digest: ctx.digest, policy: "compatible" }, "studio");
    return ctx;
  }

  // Ordinary managed folder. The signed business rule fixes the resource
  // and the operation, and only accepts the chosen id and request.
  const filesPkg = currentProgram({
    resources: [...currentProgram().resources, {
      id: "photos", label: "照片", location: "cloud", access: "owner", kind: "folder",
      encrypted: false, classification: "ordinary",
    }],
    routes: [...notebookRoutes(), {
      intent: "files.erase", operation: "records.request", display: "all",
      input: {
        resource: "photos",
        operation: { command: "fileDelete", id: { $: "id" }, request: { $: "request" } },
      },
    }],
  });
  const filesCtx = await publishSdk5(filesPkg, "r1-files", "R1 文件", "1".repeat(40));
  await directRpc("allowProgram", {
    dream: filesCtx.dream, digest: filesCtx.digest, allow: ["localCompute", "read", "write"],
  });
  for (const cap of ["fileUpload", "fileDelete"]) {
    await directRpc("grant", { dream: filesCtx.dream, cap });
  }
  filesCtx.epoch = (await directRpc("open", filesCtx)).epoch;

  // 2. SDK 5 payment + KV records dream fixture (`callFunction` payment + `records` kvDelete).
  const pointsPkg = JSON.parse(
    readFileSync(new URL("./fixtures/programs/points/dream.json", import.meta.url), "utf8"),
  );
  const payPkg = structuredClone(pointsPkg);
  payPkg.version = "0.2.0";
  const wasm = checkModule();
  assert(WebAssembly.validate(wasm));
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
  const sendActionName = "service.deliver";
  const sendAction = structuredClone(payPkg.actions[0]);
  Object.assign(sendAction, { name: sendActionName, permission: sendActionName, sideEffect: "external" });
  Object.assign(sendAction.cloud, {
    service: "deliver", target: connectors.delivery, purpose: "验证代发单次授权",
    payers: [], ceiling: 0,
  });
  payPkg.actions.push(sendAction);
  payPkg.layers.main.allow.push(sendActionName);
  payPkg.layers.main.requires = { bridge: 1 };
  payPkg.layers.bridge = businessLayer(payPkg, [
    ...notebookRoutes("invoice"),
    { intent: "bill.pay", operation: payActionName, input: { test: "r1" }, display: "all" },
    { intent: "message.send", operation: sendActionName, input: { test: { $: "test" } }, display: "all" },
  ], { issuer: 1 });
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

  const sendTarget = { ...connTarget, name: sendActionName };
  const sendOffer = await directRpc("offerConnector", { ...sendTarget, revision: 0 }, "studio");
  await directRpc("reviewConnector", {
    ...sendTarget, decision: "approved", revision: sendOffer.revision, limit: 60,
  }, "admin");
  await directRpc("setServiceKey", {
    ...sendTarget, payer: "creator", credential: connectors.credentials.creator, budget: 1000,
  }, "studio", 403);

  // 3. SDK 5 network dream fixture (`weather`).
  const weatherPkg = JSON.parse(
    readFileSync(new URL("./fixtures/programs/weather/dream.json", import.meta.url), "utf8"),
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
    readFileSync(new URL("./fixtures/programs/reminder/dream.json", import.meta.url), "utf8"),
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
    readFileSync(new URL("./fixtures/programs/conductor/dream.json", import.meta.url), "utf8"),
  );
  const reportPkg = JSON.parse(
    readFileSync(new URL("./fixtures/programs/report/dream.json", import.meta.url), "utf8"),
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
    allow: ["localCompute", "localState"],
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
    const sequence = ++studioEditionSeq;
    const pkg = currentProgram({ version: "1.0." + sequence, title: "版本 " + sequence });
    const { digest } = await stageProgram(
      { rpc: directRpc, db, instance, builder },
      {
        dream: studioDream, source: studioSource,
        revision: sequence.toString(16).padStart(40, "a"), pkg,
      },
    );
    return digest;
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
    return busyMs;
  }

  // Real login through real `client.rs` (traveler/studio) + real `identity`!
  async function loginViaClient({
    product = "traveler",
    preset = "personal",
    cloudAllowed = [],
    checkPrivateProvider = false,
    native = false,
    internal = false,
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
    if (internal) {
      assert(native);
      loginHeaders["sec-daydream-native"] = "1";
    }
    if (loginTool) {
      loginHeaders["x-hotel-login-tool"] = Buffer.from(JSON.stringify(loginTool)).toString(
        "base64url",
      );
    }
    const startRes = await rawHttp({
      port: clientPort,
      path: "/client/login?mode=" + (internal ? "internal" : "external"),
      method: "POST",
      headers: loginHeaders,
      body: JSON.stringify({ legal }),
    });
    assert.equal(startRes.status, 200);
    const pendingCookie = cookiePair(
      startRes.headers["set-cookie"],
      `__Host-ddh-${product}-pending=`,
    );
    assert(pendingCookie, "missing pending cookie");
    const { authorize, nativeProof, nativeState } = startRes.json();
    if (internal) assert(/^[\w-]{43}$/.test(nativeProof));
    else assert.equal(nativeProof, undefined);
    const ticketUrl = new URL(authorize);
    assert.equal(ticketUrl.origin, identityOrigin);
    const identity = (path, headers = {}, data) => {
      const options = data === undefined ? { headers } : {
        method: "POST", headers: { ...headers, origin: identityOrigin, "x-hotel-identity": "1",
          "content-type": "application/json" }, body: JSON.stringify(data),
      };
      return internal
        ? nativePage(clientPort, origin, "/client/identity",
          { cookie: pendingCookie, "x-hotel-interaction": nativeProof }, path, options)
        : rawHttp({ port: identityPort, path, ...options, headers: { host: identityHost, ...options.headers } });
    };
    const launchRes = await identity(ticketUrl.pathname + ticketUrl.search);
    assert.equal(launchRes.status, 303);
    const idCookie = cookiePair(launchRes.headers["set-cookie"], "__Host-ddh-identity=");
    assert(idCookie, "missing identity gate cookie");
    const authUrl = new URL(launchRes.headers.location);

    assert.equal(authUrl.origin, identityOrigin);
    const getAuthRes = await identity(authUrl.pathname + authUrl.search, { cookie: idCookie });
    assert.equal(getAuthRes.status, 200, `identity GET authorize failed: ${getAuthRes.status}`);

    let cbUrl;
    let privacyCookie;
    if (checkPrivateProvider) {
      const blocked = await identity("/auth/v1/hotel/provider", { cookie: idCookie }, {});
      assert.equal(blocked.status, 403);
      assert(!blocked.headers["set-cookie"]?.length);
      assert.equal(blocked.headers.location, undefined);
    }
    {
      const submitPayload = {
        email,
        password: "valid-password",
        pow: "test-proof",
        preset,
        cloudAllowed,
      };
      if (cloudAllowed.includes("cloudPrivacyRead")) submitPayload.cloudPrivacy = true;
      const postAuthRes = await identity("/auth/v1/oidc/authorize", { cookie: idCookie }, submitPayload);
      assert.equal(postAuthRes.status, 202);
      privacyCookie = cookiePair(postAuthRes.headers["set-cookie"], "__Host-ddh-privacy-");
      if (internal) assert.equal(privacyCookie, undefined);
      else assert(privacyCookie, "missing privacy browser cookie from identity");
      cbUrl = new URL(postAuthRes.json().callback);
      if (native) {
        assert.equal(cbUrl.origin, "http://127.0.0.1:54321");
        assert.equal(cbUrl.pathname, "/client/callback");
        assert(cbUrl.searchParams.get("state") === nativeState);
      }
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

    const cbRes = await rawHttp(internal ? {
      port: clientPort, path: "/client/native-callback",
      ...callback(origin, pendingCookie, nativeProof, cbUrl.searchParams),
    } : {
      port: clientPort, path: `/client/callback${cbUrl.search}`, headers: { cookie: pendingCookie },
    });
    if (internal && dropIdentityReceipt) {
      assert.equal(cbRes.status, 403);
      assert(!cbRes.headers["x-hotel-visit"] && !cbRes.headers["x-hotel-privacy"]);
      for (const phase of ["staged", "confirm", "session"])
        assert(!cookiePair(cbRes.headers["set-cookie"], `__Host-ddh-${product}-${phase}=`));
      return;
    }
    assert.equal(cbRes.status, 303);
    let sessionCookie = cookiePair(cbRes.headers["set-cookie"], `__Host-ddh-${product}-session=`);
    const visitGuard = cbRes.headers["x-hotel-visit"];
    const privacyGuard = cbRes.headers["x-hotel-privacy"];
    if (native && !dropIdentityReceipt) {
      assert(visitGuard, "native login with identity visit receipt must return x-hotel-visit");
      assert(privacyGuard, "native login with identity must return x-hotel-privacy");
    }

    if (native) {
      assert(!sessionCookie, "callback must not issue a business credential");
      const staged = cookiePair(cbRes.headers["set-cookie"], `__Host-ddh-${product}-staged=`);
      assert(staged, "missing summary receipt");
      const headers = { origin, "x-daydream": "4", cookie: staged };
      if (visitGuard) headers["x-hotel-visit"] = visitGuard;
      if (privacyGuard) headers["x-hotel-privacy"] = privacyGuard;
      const next = (path) => rawHttp({ port: clientPort, path, method: "POST", headers });
      const summary = await next("/client/native-summary");
      assert.equal(summary.status, 200);
      assert.equal(summary.json().product, product);
      headers.cookie = cookiePair(summary.headers["set-cookie"], `__Host-ddh-${product}-confirm=`);
      assert(headers.cookie, "missing local confirmation receipt");
      const confirmed = await next("/client/native-confirm");
      assert.equal(confirmed.status, 204, confirmed.text);
      sessionCookie = cookiePair(confirmed.headers["set-cookie"], `__Host-ddh-${product}-session=`);
    }
    if (!native) sessionCookie = await confirmWeb("http://127.0.0.1:" + clientPort, cbRes, { product });
    assert(sessionCookie, "missing session cookie");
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

    async function decide(opened, fields, action = payActionName) {
      assert.equal(opened.state, "pending");
      const target = new URL(opened.url);
      assert.equal(target.origin, identityOrigin);
      const managePath = target.pathname;
      assert.equal(managePath, "/_ddh/manage/" + opened.id);
      const credentials = {
        cookie: sessionCookie, "x-hotel-privacy": privacyGuard, "x-hotel-prompt": opened.id,
      };
      const read = (proof) => rawHttp({
        port: clientPort, path: "/client/privacy",
        ...operation(origin, proof, managePath),
      });
      if (internal) {
        assert.equal(opened.mode, "internal");
        for (const proof of [
          { cookie: sessionCookie, "x-hotel-prompt": opened.id },
          { ...credentials, "x-hotel-privacy": visitGuard },
          { ...credentials, "x-hotel-prompt": uuid() },
        ]) assert.equal((await read(proof)).status, 403);
        const direct = await rawHttp({ port: identityPort, path: managePath, headers: { host: identityHost } });
        assert.equal(direct.status, 403);
      }
      const getRes = internal
        ? await nativePage(clientPort, origin, "/client/privacy", credentials, managePath)
        : await rawHttp({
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
      if (fields.op === "confirm_once") {
        assert(getRes.text.includes('value="confirm_once"'));
        assert(getRes.text.includes(action));
        if (action === sendActionName) {
          assert(getRes.text.includes("确认本次代发"));
          assert(getRes.text.includes(connectors.delivery));
          assert(!getRes.text.includes("付款方"));
        } else {
          assert.equal(action, payActionName);
          assert(getRes.text.includes("10"));
        }
      }
      const form = {
        method: "POST",
        headers: {
          origin: identityOrigin,
          "content-type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          csrf: csrfMatch[1],
          ...fields,
        }).toString(),
      };
      const postRes = internal
        ? await nativePage(clientPort, origin, "/client/privacy", credentials, managePath, form)
        : await rawHttp({
            port: identityPort, path: managePath, ...form,
            headers: { ...form.headers, host: identityHost, cookie: privacyCookie,
              "sec-fetch-site": "same-origin", "sec-fetch-dest": "document" },
          });
      assert.equal(postRes.status, 200, `POST /_ddh/manage failed: ${postRes.status}`);
      const checkRes = await rpc("checkManagePrompt", { prompt: opened.id }, 200);
      assert.equal(checkRes.state, fields.op === "cancel" ? "cancelled" : "completed");
      if (internal) {
        const duplicate = await rawHttp({
          port: clientPort, path: "/client/privacy", ...operation(origin, credentials, managePath, form),
        });
        assert([403, 410].includes(duplicate.status), "used prompt was not rejected");
      }
      return checkRes.actionTaken;
    }

    async function revokeOnManage(scope) {
      const opened = await rpc("openCloudManage", { kind: "login" });
      const answer = await decide(opened, { op: "revoke_login", scope });
      assert.equal(answer.revoked, scope);
      return (await rpc("me")).loginChoices.cloudAllowed;
    }

    async function logout() {
      const res = await rawHttp({
        port: clientPort,
        path: "/client/logout",
        method: "POST",
        headers: baseHeaders(false),
      });
      assert.equal(res.status, 200);
      assert.deepEqual(res.json(), { signedOut: true, revoked: true });
    }

    return { me, native, visitGuard, privacyGuard, rpc, decide, revokeOnManage, logout };
  }

  async function refreshEpochs() {
    for (const ctx of [filesCtx, payCtx, weatherCtx, reminderCtx, conductorCtx, reportCtx]) {
      ctx.epoch = (await directRpc("open", ctx)).epoch;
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

  // Native requests enter the internal transport after the native runtime.
  // The Web gateway owns the runtime and must issue a real per-intent ticket.
  async function launch(session, ctx) {
    const opened = await session.rpc("open", ctx);
    assert.equal(opened.epoch, ctx.epoch);
    const dispatch = session.native ? null : await attachBusiness(session.rpc, ctx, opened);
    const networkRun = uuid();
    return async (intent, input, invoke) => {
      const turn = dispatch && await dispatch(intent, input);
      const business = turn ? { dreamCall: turn.ticket } : {};
      const network = turn
        ? { localSession: turn.localSession, localChannel: turn.localChannel }
        : { networkRun };
      try {
        const value = await invoke({ business, network, call: turn?.call });
        if (turn) {
          if (value?.error) await turn.cancel();
          else await turn.present(value);
        }
        return value;
      } catch (error) {
        if (turn) await turn.cancel().catch(() => {});
        throw error;
      }
    };
  }

  async function uploadPhoto(seed) {
    const bytes = Buffer.from(
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
      "base64",
    );
    const request = uuid();
    const { run } = await seed.rpc("startPrivacyRun", filesCtx);
    const upload = (operation) => seed.rpc("privacyRead", {
      ...filesCtx, run, resource: "photos", request: uuid(), operation: { ...operation, request },
    });
    try {
      const { value: { id } } = await upload({
        command: "fileBegin", bytes: bytes.length, kind: "image/png", name: "travel.png",
        checksum: hash(hash(bytes)),
      });
      await upload({
        command: "filePart", id, part: 0, data: bytes.toString("base64"), sha256: hash(bytes),
      });
      await upload({ command: "fileCommit", id });
      return id;
    } finally {
      await seed.rpc("endPrivacyRun", { ...filesCtx, run });
    }
  }

  async function removePhoto(session, seed) {
    const id = await uploadPhoto(seed);
    const files = await launch(session, filesCtx);
    const { run } = await session.rpc("startPrivacyRun", filesCtx);
    const input = { id, request: uuid() };
    try {
      const reply = await files("files.erase", input, ({ business, call }) => {
        const operation = { command: "fileDelete", ...input };
        if (call) assert.deepEqual(call.input, { resource: "photos", operation });
        return session.rpc("privacyRead", {
          ...filesCtx, ...business, run, resource: "photos", request: uuid(), operation,
        });
      });
      assert(Object.hasOwn(reply, "value"));
    } finally {
      await session.rpc("endPrivacyRun", { ...filesCtx, run });
    }
  }

  async function removeRecord(session, book) {
    const key = "note-" + uuid();
    const value = "ordinary";
    const commit = (intent, input, action) => book(intent, input, ({ business, call }) => {
      const operation = { kind: "commit", actions: [action] };
      if (call) assert.deepEqual(call.input, { resource: "invoice", operation });
      return session.rpc("records", {
        ...payCtx, ...business, resource: "invoice", operation: { ...operation, request: uuid() },
      });
    });
    const changed = await commit("book.save", { key, value }, { kind: "kvSet", key, value, overwrite: true });
    const revision = changed.changes[0].revision;
    assert(revision);
    await commit("book.erase", { key, revision }, { kind: "kvDelete", key, revision });
    const keys = await book("book.keys", {}, ({ business }) => session.rpc("records", {
      ...payCtx, ...business, resource: "invoice", operation: { kind: "kvList" },
    }));
    assert(!JSON.stringify(keys).includes(key), "a successful removal must persist");
  }

  async function acquireNetwork(session) {
    const weather = await launch(session, weatherCtx);
    await weather("weather.developer", {}, async ({ business, network }) => {
      const route = { ...weatherCtx, ...business, ...network, service: "forecast", provider: "developer" };
      const status = await session.rpc("network", { ...route, op: "status" });
      assert(status.approval);
      const lease = await session.rpc("network", {
        ...route, op: "acquire", approval: status.approval,
        ...(session.native ? { requestTag: uuid() } : {}),
      });
      assert(lease.lease);
      await session.rpc("releaseNetwork", { lease: lease.lease });
      return { done: true };
    });
  }

  async function sendReminder(session) {
    const timer = await launch(session, reminderCtx);
    await session.rpc("pushDevice", { op: "bind", channel: "hotel" });
    const sent = await timer("timer.send", {}, ({ business }) => session.rpc("notifications", {
      ...reminderCtx, ...business, op: "send", kind: "instant", category: "timer", request: uuid(),
    }));
    assert.equal(sent.authorized, true);
    assert.equal(sent.basis, "saved");
  }

  const payment = () => ({
    ...payCtx, ...connTarget, source: "main", input: { test: "r1" }, request: uuid(), payer: "creator",
  });

  async function chargeOnce(session, book, verifyCancellation = false) {
    const charge = payment();
    const invoke = (status) => book("bill.pay", {}, ({ business, call }) => {
      if (call) assert.deepEqual(call.input, charge.input);
      return session.rpc("callFunction", { ...charge, ...business }, status);
    });
    const propose = () => session.rpc("openCloudManage", { kind: "payment", charge });
    // Even selecting payment at login cannot replace this personal decision.
    assert.equal((await invoke(403)).error, "PAYMENT_CONFIRMATION_REQUIRED");
    if (verifyCancellation) {
      assert.equal((await session.rpc("allowFunction", { ...charge, allow: true }, 403)).error,
        "HIGHER_PRIVILEGE_REQUIRED");
      const pending = await propose();
      assert.equal((await invoke(403)).error, "PAYMENT_CONFIRMATION_REQUIRED");
      assert.deepEqual(await session.decide(pending, { op: "cancel" }), { cancelled: true });
      assert.equal((await invoke(403)).error, "PAYMENT_CONFIRMATION_REQUIRED");
      const timeout = await propose();
      await db.query("UPDATE cloud_manage_prompt SET expires=clock_timestamp() WHERE id=$1", [timeout.id]);
      assert.equal((await session.rpc("checkManagePrompt", { prompt: timeout.id })).state, "expired");
      assert.equal((await invoke(403)).error, "PAYMENT_CONFIRMATION_REQUIRED");
      // A fresh request gets an independent decision.
      charge.request = uuid();
    }
    const pending = await propose();
    assert.deepEqual(await session.decide(pending, { op: "confirm_once" }), {
      confirmed: "payment", request: charge.request,
    });
    const paid = await invoke(200);
    assert.equal(paid.billing.payer, "creator");
    assert.equal(paid.billing.cost, 10);
    assert.equal((await invoke(200)).replay, true);
  }

  async function verifyOutbound(session, book, preselected) {
    const target = { ...payCtx, ...sendTarget, source: "main" };
    const send = { ...target, input: { test: "r1" }, request: uuid() };
    const before = connectors.sends.length;
    const bills = connectors.attempts.length;
    const invoke = (status, data = send) =>
      book("message.send", data.input, ({ business, call }) => {
        if (call) assert.deepEqual(call.input, data.input);
        return session.rpc("callFunction", { ...data, ...business }, status);
      });
    const propose = () => session.rpc("openCloudManage", { kind: "outboundSend", send });
    const grant = (allow) => session.rpc("allowFunction", { ...target, allow });
    await grant(false);
    assert.equal((await invoke(403)).error, "FUNCTION_CONSENT_REQUIRED");
    await grant(true);
    const access = await session.rpc("functionAccess", target);
    assert.equal(access.allowed, true);
    assert.equal(access.outboundPreallowed, preselected);
    assert.equal(access.connector.target, connectors.delivery);
    assert.equal((await session.rpc("openCloudManage", {
      kind: "payment", charge: send,
    }, 403)).error, "HIGHER_PRIVILEGE_REQUIRED");
    assert.equal((await session.rpc("openCloudManage", {
      kind: "outboundSend", send: payment(),
    }, 403)).error, "HIGHER_PRIVILEGE_REQUIRED");
    assert.equal((await invoke(400, { ...send, payer: "traveler" })).error, "INVALID_FUNCTION");
    if (!preselected) {
      assert.equal((await invoke(403)).error, "OUTBOUND_CONFIRMATION_REQUIRED");
      assert.deepEqual(await session.decide(await propose(), { op: "cancel" }), { cancelled: true });
      assert.equal((await invoke(403)).error, "OUTBOUND_CONFIRMATION_REQUIRED");
      assert.deepEqual(await session.decide(await propose(), { op: "confirm_once" }, sendActionName),
        { confirmed: "outboundSend", request: send.request });
      const changed = { ...send, input: { test: "different" } };
      assert.equal((await invoke(403, changed)).error, "OUTBOUND_CONFIRMATION_REQUIRED");
      await grant(false);
      await grant(true);
      assert.equal((await invoke(403)).error, "OUTBOUND_CONFIRMATION_REQUIRED");
      await session.decide(await propose(), { op: "confirm_once" }, sendActionName);
    }
    assert.equal(connectors.sends.length, before);
    const result = await invoke(200);
    assert.deepEqual(result.value, { accepted: true });
    assert(!Object.hasOwn(result, "billing"));
    assert.equal((await invoke(200)).replay, true);
    assert.equal(connectors.sends.length, before + 1);
    assert.equal(connectors.sends.at(-1).authorization, undefined);
    assert.deepEqual(connectors.sends.at(-1).body.input, send.input);
    if (preselected) {
      const redirected = { ...send, input: { test: "redirect" }, request: uuid() };
      for (let i = 0; i < 2; i++)
        assert.equal((await invoke(503, redirected)).error, "OUTBOUND_RESULT_UNKNOWN");
      assert.equal(connectors.sends.length, before + 2);
    } else {
      assert.equal((await invoke(403, { ...send, request: uuid() })).error,
        "OUTBOUND_CONFIRMATION_REQUIRED");
    }
    assert.equal(connectors.attempts.length, bills);
  }

  async function verifyOutboundLimit(session, book) {
    const before = connectors.sends.length;
    async function limit(cap) {
      const status = await directRpc("connectorAccess", sendTarget, "admin");
      const revoked = await directRpc("reviewConnector", {
        ...sendTarget, revision: status.revision, decision: "revoked",
      }, "admin");
      const offer = await directRpc("offerConnector", {
        ...sendTarget, revision: revoked.revision,
      }, "studio");
      await directRpc("reviewConnector", {
        ...sendTarget, revision: offer.revision, decision: "approved", limit: cap,
      }, "admin");
    }
    const invoke = (request, expected) => book("message.send", { test: "r1" }, ({ business }) =>
      session.rpc("callFunction", {
        ...payCtx, ...sendTarget, ...business, source: "main", input: { test: "r1" }, request,
      }, expected));
    await limit(before + 2);
    try {
      const request = uuid();
      const pair = await Promise.all([invoke(request, [200, 503]), invoke(request, [200, 503])]);
      assert.equal(pair.filter((r) => r.replay === false).length, 1);
      assert(pair.every((r) => r.value?.accepted || r.error === "OUTBOUND_RESULT_UNKNOWN"));
      assert.equal(connectors.sends.length, before + 1);
      const last = await Promise.all([invoke(uuid(), [200, 429]), invoke(uuid(), [200, 429])]);
      assert.equal(last.filter((r) => r.value?.accepted).length, 1);
      assert.equal(last.filter((r) => r.error === "FUNCTION_RATE_LIMIT").length, 1);
      assert.equal((await invoke(request, 200)).replay, true);
      assert.equal((await invoke(uuid(), 429)).error, "FUNCTION_RATE_LIMIT");
      assert.equal(connectors.sends.length, before + 2);
    } finally {
      await limit(60);
    }
  }

  async function rejectBorrowedAuthority(session) {
    const denial = await session.rpc("check", { ...dreamInvokePayload(), interactive: true }, 403, {
      extraHeaders: { "x-hotel-automation": "1" },
    });
    assert.equal(denial.error, "LOGIN_PERMISSION_DENIED");
    const paired = await session.rpc("records", {
      ...payCtx, pairedReader: { pair: uuid(), name: "Bot" }, resource: "invoice",
      operation: { kind: "kvList" }, interactive: true,
    }, 403);
    assert.equal(paired.error, "LOGIN_PERMISSION_DENIED");
    assert.equal((await session.rpc("openCloudManage", {
      kind: "payment", charge: payment(),
    }, 403, { extraHeaders: { "x-hotel-automation": "1" } })).error, "LOGIN_PERMISSION_DENIED");
    if (!session.native) {
      const missingModule = await session.rpc("records", {
        ...payCtx, resource: "invoice", operation: { kind: "kvList" },
      }, 403);
      assert.equal(missingModule.error, "LOCAL_BACKEND_REQUIRED");
    }
  }

  async function requireLogin(session, opts = {}) {
    const data = {
      ...payCtx, resource: "invoice",
      operation: {
        kind: "commit", request: uuid(),
        actions: [{ kind: "kvDelete", key: "absent", revision: "1" }],
      },
    };
    for (const [cmd, payload] of [
      ["records", data], ["check", dreamInvokePayload()], ["callFunction", payment()],
      ["openCloudManage", { kind: "payment", charge: payment() }],
    ]) {
      const out = await session.rpc(cmd, { ...payload, interactive: true }, 403, opts);
      assert.equal(out.error, "LOGIN_PERMISSION_DENIED", cmd);
    }
  }

  const choices = ["crossDreamDelegation", "destructiveDelete", "outboundSend", "payment"];
  const seed = await loginViaClient({ native: true });
  assert.equal(seed.me.loginChoices.preset, "personal");
  assert.deepEqual(seed.me.loginChoices.cloudAllowed, []);
  console.log("R1 Phase nativeLogin OK: authenticated identity receipt and local confirmation");

  async function checkPresets(native) {
    for (const preset of ["personal", "temporary", "incognito", "script", "custom"]) {
      const session = await loginViaClient({ preset, cloudAllowed: [], native });
      const { loginChoices } = session.me;
      assert.equal(loginChoices.preset, preset);
      assert.deepEqual(loginChoices.cloudAllowed, []);
      assert.equal(loginChoices.cloudPrivacy, false);
      const book = await launch(session, payCtx);
      await removeRecord(session, book);
      await removePhoto(session, seed);
      await acquireNetwork(session);
      await sendReminder(session);
      assert.equal((await session.rpc("check", dreamInvokePayload())).result.allowed, true);
      await chargeOnce(session, book, preset === "personal");
      await rejectBorrowedAuthority(session);
      if (native) {
        await requireLogin(session, { stripNativeHeaders: true });
        await requireLogin(session, { extraHeaders: { "x-hotel-visit": "invalid" } });
      }
      await session.logout();
    }
  }

  async function checkRevocation(native) {

    // Editing a preset produces the same custom selection regardless of the starting point.
    for (const cloudAllowed of [choices, ["payment"]]) {
      const session = await loginViaClient({ preset: "custom", cloudAllowed, native });
      assert.deepEqual(session.me.loginChoices.cloudAllowed, cloudAllowed);
      const book = await launch(session, payCtx);
      await chargeOnce(session, book);
      await removeRecord(session, book);
      await verifyOutbound(session, book, cloudAllowed.includes("outboundSend"));
      if (cloudAllowed.length > 1) {
        if (native) await verifyOutboundLimit(session, book);
        assert.deepEqual(await session.revokeOnManage("outboundSend"),
          choices.filter((item) => item !== "outboundSend"));
        await verifyOutbound(session, book, false);
        await sendReminder(session);
        await acquireNetwork(session);
        assert.equal((await session.rpc("check", dreamInvokePayload())).result.allowed, true);
      }
      assert.deepEqual(await session.revokeOnManage(cloudAllowed.length > 1 ? "all" : "payment"), []);
      await chargeOnce(session, book);
      await removeRecord(session, book);
      await removePhoto(session, seed);
      assert.equal((await session.rpc("check", dreamInvokePayload())).result.allowed, true);
      await session.logout();
    }
  }

  await checkPresets(false);
  console.log("R1 Phase webPresets OK: five cloud selections, business grants and mandatory approval");
  await checkRevocation(false);
  console.log("R1 Phase webRevocation OK: scope and full revocation preserve independent grants");
  await checkPresets(true);
  console.log("R1 Phase nativePresets OK: five cloud selections, business grants and native guards");
  await checkRevocation(true);
  console.log("R1 Phase nativeRevocation OK: scope and full revocation preserve independent grants");
  // Keep the external login cases above. The internal client has no
  // browser approval cookie and must use its own product for every page.
  const embedded = await loginViaClient({
    native: true, internal: true, preset: "custom", cloudAllowed: ["payment"],
  });
  assert.deepEqual(embedded.me.loginChoices.cloudAllowed, ["payment"]);
  await requireLogin(embedded, { stripNativeHeaders: true });
  const embeddedBook = await launch(embedded, payCtx);
  await chargeOnce(embedded, embeddedBook, true);
  assert.deepEqual(await embedded.revokeOnManage("payment"), []);
  await chargeOnce(embedded, embeddedBook);
  await embedded.logout();
  await loginViaClient({ native: true, internal: true, dropIdentityReceipt: true });
  const internalStudio = await loginViaClient({
    product: "studio", native: true, internal: true, preset: "custom", cloudAllowed: ["studioPublish"],
  });
  assert.deepEqual(internalStudio.me.loginChoices.cloudAllowed, ["studioPublish"]);
  assert.deepEqual(await internalStudio.revokeOnManage("studioPublish"), []);
  await internalStudio.logout();
  console.log("R1 Phase internalApproval OK: isolated traveler and studio decisions, replay, revoke and logout");
  await seed.logout();

  const publishData = (digest) => ({
    dream: studioDream, digest, ...(currentStudioDigest ? { base: currentStudioDigest } : {}),
    policy: "compatible",
  });
  for (const native of [false, true]) {
    for (const preset of ["personal", "script", "custom"]) {
      const cloudAllowed = preset === "custom" ? ["studioPublish"] : [];
      const st = await loginViaClient({ product: "studio", preset, cloudAllowed, native });
      assert.equal(st.me.loginChoices.preset, preset);
      assert.deepEqual(st.me.loginChoices.cloudAllowed, cloudAllowed);
      const digest = await stageStudioEdition();
      const request = publishData(digest);
      const deny = async (cmd, payload, opts) => {
        const res = await st.rpc(cmd, { ...payload, interactive: true }, 403, opts);
        assert.equal(res.error, "LOGIN_PERMISSION_DENIED");
      };
      await deny("publish", request, { extraHeaders: { "x-hotel-automation": "1" } });
      if (native) await deny("publish", request, { stripNativeHeaders: true });
      if (cloudAllowed.length) assert.deepEqual(await st.revokeOnManage("studioPublish"), []);
      await st.rpc("publish", request);
      currentStudioDigest = digest;
      const staged = await stageStudioDataImport(st);
      const activation = {
        dream: studioDream, op: "activate", task: staged.task, confirm: staged.plan,
        confirmDream: studioDream,
      };
      if (native) await deny("studioData", activation, { stripNativeHeaders: true });
      if (native && preset === "personal") {
        const busyMs = await verifyStudioFence(st, activation);
        console.log("R1 Phase activationFence OK: one commit after a short wait and rollback under contention", { busyMs });
      } else {
        assert.equal((await st.rpc("studioData", activation)).applied, 1);
      }
      await refreshEpochs();
      await st.logout();
    }
  }
  console.log("R1 Phase studio OK: publishing and reviewed activation respect login and product boundaries");

  // Binding a candidate reader to a login never grants that reader use of
  // the ordinary transport. The human can keep using the same account.
  for (const checkPrivateProvider of [false, true]) {
    const loginTool = {
      pair: uuid(), name: "Agent",
      commitment: createHash("sha256").update(randomBytes(32).toString("base64url")).digest("base64url"),
    };
    const session = await loginViaClient({ native: true, checkPrivateProvider, loginTool });
    await rejectBorrowedAuthority(session);
    await requireLogin(session, { stripNativeHeaders: true });
    const book = await launch(session, payCtx);
    await removeRecord(session, book);
    await chargeOnce(session, book);
    await session.logout();
  }
  console.log("R1 Phase tool OK: candidate tool cannot operate protected UI or borrow business authority");

  // A missing or invalid login proof is distinct from an empty permission list.
  for (const checkPrivateProvider of [false, true]) {
    const tr = await loginViaClient({
      native: true, checkPrivateProvider, preset: "custom", cloudAllowed: choices, dropIdentityReceipt: true,
    });
    assert.equal(tr.visitGuard, undefined);
    await requireLogin(tr);
    await tr.logout();
  }
  console.log("R1 Phase missingReceipt OK: traveler cannot use protected operations without a receipt");

  const dropped = await loginViaClient({
    product: "studio", native: true, preset: "custom",
    cloudAllowed: ["studioPublish"], dropIdentityReceipt: true,
  });
  assert.equal(dropped.visitGuard, undefined);
  const digest = await stageStudioEdition();
  assert.equal((await dropped.rpc("publish", { ...publishData(digest), interactive: true }, 403)).error,
    "LOGIN_PERMISSION_DENIED");
  await dropped.logout();
  const missing = await fetch(hotelBase + "/v2", {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-hotel-key": hotelKeys.traveler },
    body: JSON.stringify({
      subject: "alice", authenticated: Math.floor(Date.now() / 1000),
      visitExpires: Math.floor(Date.now() / 1000) + 3600,
      fromClientProxy: true, visitRequired: true,
      command: "check", data: { ...dreamInvokePayload(), interactive: true },
      product: "traveler", instance,
    }),
  });
  assert.equal(missing.status, 403);
  assert.equal((await missing.json()).error, "LOGIN_PERMISSION_DENIED");
  console.log("R1 Phase provenance OK: missing studio receipt and proxy provenance denied");

  for (const native of [false, true]) {
    const login = await loginViaClient({ checkPrivateProvider: true, native });
    assert.equal(login.me.loginChoices.preset, "personal");
    const book = await launch(login, payCtx);
    await removeRecord(login, book);
    assert.equal((await login.rpc("check", dreamInvokePayload())).result.allowed, true);
    await chargeOnce(login, book);
    await login.logout();
  }
  const studio = await loginViaClient({ product: "studio", checkPrivateProvider: true });
  await studio.rpc("publish", publishData(digest));
  await studio.logout();
  console.log("R1 Phase privateProvider OK: private provider boundary and independent payment confirmation");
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
