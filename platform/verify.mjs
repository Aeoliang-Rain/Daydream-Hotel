import { accountRoutes } from "./checks/web-account-routes.mjs";
import { confirmWeb } from "./checks/web-confirm.mjs";
import { visitReceipt } from "./checks/personal-confirmation.mjs";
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
import { cpSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import pg from "pg";
import { packageDigest, notebook } from "./checks/program-fixture.mjs";
import { workspaceSamples } from "./checks/workspace-samples.mjs";
import { recoveryProgram, exerciseFiles } from "./checks/check-files.mjs";
import { nativeRoute, routeCertificate } from "./checks/native-route.mjs";
import { callback as nativeCallback } from "./checks/native-interaction.mjs";
import { testPort } from "./transfer/test-port.mjs";
import { agreement, readyAccounts, verifyLegal, verifyRights } from "./verify-legal.mjs";
import { fixtureSource, sourceFixture } from "./checks/verify-source.mjs";
const dbUrl = process.env.TEST_DATABASE_URL;
assert(/^postgres(?:ql)?:\/\/[^/]+@127\.0\.0\.1:\d+\/daydream_test$/.test(dbUrl));
const root = mkdtempSync(join(tmpdir(), "ddh-it-"));
const binaries = resolve(process.argv[2]);
const children = [];
const load = process.argv[3] === "--load";
const preview = process.argv[3] === "--preview";
const selected = preview ? (process.argv[4] ?? "traveler") : "traveler";
// Interactive preview advertises fixed callbacks. In verification runs
// avoid the Linux outbound ephemeral range and assign distinct loopback ports.
const assigned = new Set();
async function isolatedPort() {
  for (let n = 0; n < 32; n++) {
    const port = await testPort();
    if (port < 32000 && !assigned.has(port)) {
      assigned.add(port);
      return port;
    }
  }
  throw Error("Unable to allocate test listener");
}
const ports = new Map([
  ["traveler", 4931],
  ["studio", 4932],
  ["admin", 4933],
]);
assert(ports.has(selected));
const programTest = preview && selected === "traveler" && process.argv[5] === "--test-program";
const app = programTest
  ? "http://127.0.0.1:4931"
  : preview
    ? "http://127.0.0.1:5173"
    : `http://127.0.0.1:${await isolatedPort()}`;
const backend = preview ? `http://127.0.0.1:${ports.get(selected)}` : app;
let vite;
let connectors;
let pushGateway;
let nativeIngress;
let webRoutes;
const hotel = `http://127.0.0.1:${preview ? 48541 : await isolatedPort()}`;
const issuer = `http://127.0.0.1:${preview ? 48542 : await isolatedPort()}`;
const db = new pg.Client({ connectionString: dbUrl });
const registry = await sourceFixture(db);
const instance = uuid();
const keys = Object.fromEntries(
  ["traveler", "admin", "studio"].map((k) => [k, randomBytes(32).toString("hex")]),
);
const builder = generateKeyPairSync("ed25519");
const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const enc = (x) => Buffer.from(JSON.stringify(x)).toString("base64url");
const visitKey = randomBytes(32);
const visitGate = randomBytes(32).toString("hex");
const trusted = "https://identity.example.test/auth/v1/";
let auth;
// Synthetic identity provider. A grant is usable by exactly its own
// pending handle and a start ticket is single-use even in the UI preview.
const grants = new Map();
const starts = new Map();
function redeem(ticket) {
  const key = starts.get(ticket);
  const grant = grants.get(key);
  assert.equal(grant?.ticket, ticket);
  assert(starts.delete(ticket));
  return grant.params;
}
async function loginParams(response) {
  assert.equal(response.status, 200);
  const data = await response.json();
  const target = new URL(data.authorize);
  assert.equal(target.origin, new URL(trusted).origin);
  assert.match(target.pathname, /^\/_ddh\/start\/[A-Za-z0-9_-]{43}$/);
  assert.equal(target.href, target.origin + target.pathname);
  const query = redeem(target.pathname.split("/").at(-1));
  assert.equal(query.get("code_challenge_method"), "S256");
  if (data.nativeState) assert.equal(data.nativeState, query.get("state"));
  return query;
}
let confirm = "empty";
let visitProof;
let mockedCallback;

let testSubject = "alice";
const oidc = createServer(async (req, res) => {
  if (req.url === "/private/status") {
    assert.equal(req.headers["x-identity-key"], visitGate);
    return res.end(JSON.stringify({
      origin: new URL(trusted).origin, product: selected,
      webCallback: mockedCallback, visitKeyConfigured: true, privacyEntryConfigured: true,
    }));
  }
  if (req.url === "/private/grant" || req.url === "/private/finish") {
    assert.equal(req.headers["x-identity-key"], visitGate);
    let body = "";
    for await (const data of req) body += data;
    const request = JSON.parse(body);
    if (req.url.endsWith("/grant")) {
      assert.equal(request.instance, instance);
      const url = new URL(request.authorize);
      assert.equal(url.origin + url.pathname, trusted + "oidc/authorize");
      const ticket = randomBytes(32).toString("base64url");
      assert(!grants.has(request.handle));
      assert(Number.isSafeInteger(request.policyRevision) && request.policyRevision >= 0);
      grants.set(request.handle, {
        ticket, params: url.searchParams, choice: confirm, revision: request.policyRevision,
        native: !request.web && request.mode === "internal",
      });
      starts.set(ticket, request.handle);
      const now = Date.now();
      return res.end(JSON.stringify({ ticket, ticketExpiresAt: now + 180_000, loginExpiresAt: now + 300_000 }));
    }
    const grant = grants.get(request.handle);
    if (!grant) return res.writeHead(404).end();
    grants.delete(request.handle);
    if (starts.delete(grant.ticket)) return res.writeHead(204).end();
    const op = createHash("sha256")
      .update(
        JSON.stringify([
          "ddh/cloud-privacy/1",
          instance,
          selected,
          grant.params.get("nonce"),
          "synthetic",
        ]),
      )
      .digest("hex");
    if (grant.choice === "accept") visitProof = visitReceipt(visitKey, op);
    const receipt = grant.choice === "empty" ? visitReceipt(visitKey, op, "", "") : visitProof;
    if (grant.choice === "skip") return res.writeHead(204).end();
    if (grant.native) {
      const issued = Math.floor(Date.now() / 1000);
      const scope = [instance, selected, op, "internal", new URL(trusted).origin, false,
        issued, grant.params.get("client_id"), grant.revision];
      const proof = createHmac("sha256", visitKey)
        .update(JSON.stringify(["ddh-cloud-privacy-v1", "login", scope])).digest("base64url");
      res.setHeader("x-hotel-interaction", issued + "." + proof);
    }
    return res.writeHead(204, { "x-hotel-cloud-receipt": receipt }).end();
  }
  if (preview && req.url.startsWith("/_ddh/start/")) {
    const ticket = req.url.slice("/_ddh/start/".length);
    if (!starts.has(ticket)) return res.writeHead(404).end();
    const params = redeem(ticket);
    if (
      params.get("redirect_uri") !== `${app}/client/callback` ||
      params.get("client_id") !== "demo"
    )
      return res.writeHead(400).end();
    auth = params;
    const back = new URL("/client/callback", app);
    back.searchParams.set("state", auth.get("state"));
    back.searchParams.set("code", "synthetic");
    return res.writeHead(303, { location: back.href }).end();
  }
  if (req.url === "/jwks")
    return res.end(
      JSON.stringify({
        keys: [{ kid: "test", alg: "RS256", use: "sig", ...publicKey.export({ format: "jwk" }) }],
      }),
    );
  if (!["/token", "/visit/token"].includes(req.url)) return res.writeHead(404).end();
  let b = "";
  for await (const chunk of req) b += chunk;
  const data = new URLSearchParams(b);
  assert.equal(data.get("code"), "synthetic");
  assert.equal(
    createHash("sha256").update(data.get("code_verifier")).digest("base64url"),
    auth.get("code_challenge"),
  );
  const now = Math.floor(Date.now() / 1000);
  const head = `${enc({ alg: "RS256", kid: "test" })}.${enc({
    iss: trusted,
    aud: "demo",
    sub: testSubject,
    iat: now,
    exp: now + 300,
    nonce: auth.get("nonce"),
    auth_time: now,
  })}`;
  res.end(
    JSON.stringify({
      id_token: `${head}.${sign("RSA-SHA256", Buffer.from(head), privateKey).toString("base64url")}`,
    }),
  );
});
async function run(name, bind, env, health) {
  const child = spawn(join(binaries, name + (process.platform === "win32" ? ".exe" : "")), [], {
    cwd: root,
    env: {
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      TMP: root,
      TEMP: root,
      HOTEL_ID: instance,
      HOTEL_BIND: bind.slice(7),
      ...env,
    },
    stdio: "inherit",
    windowsHide: true,
  });
  children.push(child);
  for (let i = 0; i < 100; i++) {
    if (child.exitCode !== null) throw Error(`${name} failed`);
    if (
      await fetch(bind + health)
        .then((r) => r.ok)
        .catch(() => false)
    )
      return;
    await delay(100);
  }
  throw Error("startup timed out");
}
async function rpc(
  command,
  data = {},
  product = "traveler",
  status = 200,
  subject = "alice",
  key = keys[product],
  pushSession = undefined,
  interactive = false,
  sequence = undefined,
  extra = {},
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
  const r = await fetch(`${hotel}/v2`, {
    ...(load ? { signal: AbortSignal.timeout(15000) } : {}),
    method: "POST",
    headers: { "Content-Type": "application/json", "x-hotel-key": key },
    body: JSON.stringify({
      ...extra,
      subject,
      interactive,
      pushSession,
      legalSequence,
      visitExpires: Math.floor(Date.now() / 1000) + 3600,
      authenticated: Math.floor(Date.now() / 1000),
      command,
      data,
      product,
      instance,
    }),
  });
  const text = await r.text();
  let value = {};
  if (text) {
    try {
      value = JSON.parse(text);
    } catch {
      value = { error: r.ok ? "INVALID_RESPONSE" : r.status === 408 ? "REQUEST_TIMEOUT" : "UPSTREAM_UNAVAILABLE" };
    }
  } else if (!r.ok) {
    value = { error: r.status === 408 ? "REQUEST_TIMEOUT" : "UPSTREAM_UNAVAILABLE" };
  }
  assert.ok([status].flat().includes(r.status), `${command} ${r.status} ${JSON.stringify(value)}`);
  return value;
}
async function runSuite() {
  await db.connect();
  const schema = `it_${randomBytes(8).toString("hex")}`;
  await db.query(`CREATE SCHEMA ${schema}`);
  await db.query(`SET search_path=${schema}`);
  const url = new URL(dbUrl);
  url.searchParams.set("options", `-csearch_path=${schema}`);
  writeFileSync(join(root, "daydream.volume"), instance);
  const useBucket = process.env.TEST_S3_ENDPOINT === "http://127.0.0.1:39614";
  const files = useBucket
    ? {
        FILE_BACKEND: "s3",
        FILE_S3_ENDPOINT: process.env.TEST_S3_ENDPOINT,
        FILE_S3_REGION: "garage",
        FILE_S3_BUCKET: "ddh-qa",
        FILE_S3_PREFIX: "validation",
        FILE_S3_ACCESS_KEY: process.env.TEST_S3_ACCESS_KEY,
        FILE_S3_SECRET_KEY: process.env.TEST_S3_SECRET_KEY,
      }
    : // A disposable test directory can be on a nearly full shared runner disk.
      // Keep the absolute reserve and test pressure separately on an isolated volume.
      { FILE_ROOT: root, FILE_RESERVE_PERCENT: "0" };
  if (!preview) {
    const { prepareConnectors } = await import("./verify-functions.mjs");
    if (process.argv[3] === "--test-push-adapters") {
      const { testGateway } = await import("./checks/verify-push.mjs");
      pushGateway = testGateway();
    }
    connectors = await prepareConnectors(root, pushGateway?.handle);
  }
  await run(
    "hotel",
    hotel,
    {
      ...files,
      PUBLIC_GIT_ORIGIN: registry.origin,
      ...connectors?.env,
      ...pushGateway?.config(connectors),
      DATABASE_URL: url.href,
      KEY_ADMIN: keys.admin,
      HOTEL_VISIT_KEY: visitKey.toString("base64url"),
      HOTEL_SYNC_KEY: randomBytes(32).toString("base64url"),
      BUILDER_PUBLIC_KEY: builder.publicKey.export({ format: "jwk" }).x,
      KEY_STUDIO: keys.studio,
      KEY_TRAVELER: keys.traveler,
    },
    "/ready",
  );
  await registry.setup();
  await db.query(
    "insert into traveler(subject,name,operator,creator) values ('alice','旅者',true,true),('bob','Bob',false,false)",
  );
  let legal = agreement(await verifyLegal({ db, rpc }));
  await readyAccounts(db, false);
  await rpc("me", {}, "admin", 403, "bob");
  await rpc("me", {}, "admin", 403, "alice", keys.traveler);
  await rpc("storage", {}, "traveler", 403);
  if (!preview && !load) {
    const { verifyTrust } = await import("./check-devices.mjs");
    await verifyTrust({ rpc, db, instance, hotel, visitKey, binaries, database: url.href });
  }
  const { id: dream } = await rpc(
    "create",
    {
      slug: "book",
      summary: "阅读",
      category: "书籍",
      title: "旅途手记",
      source: fixtureSource(db, "book"),
    },
    "studio",
  );
  const manifest = preview ? workspaceSamples()[0] : recoveryProgram();
  const digest = packageDigest(manifest);
  const revision = "a".repeat(40);
  const version = manifest.version;
  await rpc("queue", { dream, revision }, "studio");
  await rpc("publish", { dream, digest, policy: "compatible" }, "studio", 409);
  await db.query(
    "insert into edition(dream_id,digest,version,revision,sdk,manifest,signature) values($1,$2,$3,$4,5,$5,$6)",
    [dream, digest, version, revision, manifest, Buffer.alloc(64)],
  );
  await db.query("update build_job set status='verified',digest=$1 where dream_id=$2 and revision=$3", [digest, dream, revision]);
  await rpc("publish", { dream, digest, policy: "compatible" }, "studio", 409);
  const signature = sign(
    null,
    Buffer.from(
      ["ddh-program-v1", instance, dream, revision, fixtureSource(db, "book"), digest].join("\n"),
    ),
    builder.privateKey,
  );
  await db.query("update edition set signature=$1 where dream_id=$2", [signature, dream]);
  await verifyLegal({ db, rpc, scope: { dream, digest } });
  await readyAccounts(db);
  if (!preview) await verifyRights({ db, rpc, dream });
  assert.equal((await rpc("forgeState", {}, "studio")).publicGitOrigin, registry.origin);
  for (const [mode, expected] of [
    ["hidden", 502],
    ["redirect", 502],
    ["oversize", 400],
    ["changed", 409],
  ]) {
    registry.serve(mode);
    await rpc("publish", { dream, digest, policy: "compatible" }, "studio", expected);
    assert.equal((await rpc("catalog")).length, 0);
  }
  registry.serve();
  console.log(
    "Public source unavailable, redirected, oversized and changed all stopped publication",
  );
  await rpc("publish", { dream, digest, policy: "compatible" }, "studio");
  assert.equal((await rpc("catalog")).length, 1);
  await rpc("favorites", { ids: [dream], revision: 0 });
  await rpc("favorites", { ids: [], revision: 0 }, "traveler", 409);
  await rpc("review", { dream, score: 4, text: "好" });
  assert.equal((await rpc("reviews", { dream }))[0].score, 4);
  if (!preview) {
    const { verifyListing } = await import("./checks/verify-listing.mjs");
    await verifyListing({ rpc, db, dream });
  }
  const data = {
    dream, version, sdk: 5, digest, epoch: 1,
    protocolVersion: 5, manifestVersion: 1, hostSdkVersion: "0.7.0",
  };
  const notes = notebook(rpc, data);
  const entry = { key: "book", value: "A", request: uuid() };
  await rpc("open", data, "traveler", 403);
  if (preview) await rpc("allowProgram", {dream, digest, allow: []});
  else await notes.admit();
  const health = await fetch(`${hotel}/ready`).then((r) => r.json());
  assert.deepEqual(health.protocols, [5]);
  assert.equal(health.manifestVersion, 1);
  assert.equal(health.protocolVersion, 5);
  assert.equal((await rpc("me")).version, "0.3.4");
  assert.deepEqual((await rpc("catalog"))[0].protocols, [5]);
  const { verifyProtocol } = await import("./checks/verify-protocol.mjs");
  await verifyProtocol({ rpc, db, hotel, data });
  await rpc("open", { ...data, hostSdkVersion: 4 }, "traveler", 400);
  await rpc("open", { ...data, hostSdkVersion: "1.0.0", protocolVersion: 5, manifestVersion: 1 });
  await rpc("open", { ...data, manifestVersion: 2 }, "traveler", 409);
  await rpc("open", { ...data, protocolVersion: 3 }, "traveler", 409);
  assert.deepEqual((await rpc("open", data)).result, manifest);
  assert.equal((await rpc("catalog"))[0].online, 1);
  if (load) {
    const { verifyLoad } = await import("./checks/verify-load.mjs");
    await verifyLoad({ tier: process.argv[4], db, rpc, root, data, pid: children[0].pid });
    return;
  }
  if (!preview) {
  await rpc("revoke", { dream, cap: "open" });
  await rpc("open", data, "traveler", 403);
  await notes.read(entry.key, 403);
  await notes.admit();
  await db.query("update edition set manifest='{}' where dream_id=$1", [dream]);
  await notes.read(entry.key, 400);
  await db.query("update edition set manifest=$1 where dream_id=$2", [manifest, dream]);
  {
    const user = (await rpc("me")).id;
    const initial = await rpc("sdkPolicy", {}, "admin");
    let revision = initial.revision;
    const studio = await rpc("sdkPolicy", { dream }, "studio");
    const member = studio.people[0].id;
    assert.notEqual(user, member);
    assert.equal(JSON.stringify(studio.people).includes(user), false);
    async function adjust(cmd, params, product = "admin", expected = 200) {
      const result = await rpc(cmd, { ...params, dream, revision }, product, expected);
      if (expected === 200) revision = result.revision;
    }
    const cap = "write";
    const policy = (mode, rules = [], product = "admin") =>
      adjust("setSdkPolicy", { mode, cap, rules }, product);
    const dataCaps = () => rpc("capabilities", { dream });
    const deny = async (reason) => {
      assert.equal((await dataCaps()).denied.write, reason);
      assert.equal((await notes.set(entry, 403)).error, reason);
    };
    await policy("disabled");
    await rpc(
      "setSdkPolicy",
      { revision: initial.revision, cap, rules: [], mode: "open" },
      "admin",
      409,
    );
    await deny("CAPABILITY_DISABLED");
    await rpc("allowProgram", {dream, digest, allow:["localCompute","read","write"]}, "traveler", 403);
    await rpc("revoke", { dream, cap });
    await rpc("close", { dream });
    await policy("specified");
    await deny("CAPABILITY_DISABLED");
    await adjust("decideAccess", { cap, target: dream, status: "specified" });
    assert.equal((await dataCaps()).denied.write, "CONSENT_REQUIRED");
    await notes.admit();
    await policy("approval");
    await deny("APPROVAL_REQUIRED");
    await adjust("requestAccess", { cap, reason: "save notes" }, "studio");
    await adjust("decideAccess", { cap, target: dream, status: "approved" }, "studio", 403);
    await adjust("decideAccess", { cap, target: dream, status: "approved" });
    assert.ok((await dataCaps()).available.includes(cap));
    await adjust("decideAccess", { cap, target: dream, status: "revoked" });
    await deny("APPROVAL_REQUIRED");
    const role = uuid();
    const group = uuid();
    await adjust("setMembership", { person: user, roles: [role], groups: [group] });
    const rules = [
      { who: { Group: group }, effect: "Deny" },
      { who: { Role: role }, effect: "Allow" },
    ];
    await policy("open", rules);
    await deny("POLICY_DENIED");
    rules.push({ who: { Person: user }, effect: "Allow" });
    await policy("open", rules);
    assert.ok((await dataCaps()).available.includes(cap));
    await policy("open", [{ who: { Person: member }, effect: "Block" }], "studio");
    await deny("POLICY_DENIED");
    await policy("open", [{ who: { Person: member }, effect: "Allow" }], "studio");
    await policy("open", [...rules, { who: "Everyone", effect: "Block" }]);
    await deny("POLICY_DENIED");
    await policy("open");
    const personal = { scope: "person", target: user, item: 20, bytes: 4 };
    const pair = { scope: "member", target: member, item: 9, bytes: 5 };
    const total = { scope: "dream", target: dream, item: 12, bytes: 5 };
    await adjust("setQuota", pair, "admin", 403);
    await adjust("setQuota", personal, "studio", 403);
    await adjust("setQuota", { ...pair, target: user }, "studio", 403);
    await adjust("setQuota", personal);
    await adjust("setQuota", pair, "studio");
    await adjust("setQuota", total);
    assert.deepEqual((await dataCaps()).limits, {
      recordBytes: 9,
      storageBytes: 4,
      remainingBytes: 4,
    });
    await notes.set({ ...entry, value: "oversized!" }, 413);
    assert.equal(
      (await notes.set({ ...entry, value: "abc" }, 409)).error,
      "QUOTA_EXCEEDED",
    );
    await notes.admit("bob");
    await rpc("open", data, "traveler", 200, "bob");
    const race = { ...entry, key: "race", request: uuid() };
    const subjects = ["alice", "bob"];
    const results = await Promise.all(
      subjects.map((u) => notes.set(race, [200, 409], u)),
    );
    assert.equal(results.filter((x) => x.error === "QUOTA_EXCEEDED").length, 1);
    const winner = results.findIndex((x) => x.changes);
    const reduced = { ...total, bytes: 0 };
    await adjust("setQuota", reduced);
    const duplicate = await notes.set(race, 200, subjects[winner]);
    assert.equal(duplicate.replay, true);
    assert.deepEqual(duplicate.changes, results[winner].changes);
    await notes.remove(
      { ...race, revision: results[winner].changes[0].revision, request: uuid() },
      200, subjects[winner],
    );
    await adjust("setQuota", { ...personal, inherit: true });
    await adjust("setQuota", { ...pair, inherit: true }, "studio");
    await adjust("setQuota", { ...total, inherit: true });
    assert.deepEqual((await dataCaps()).limits, { recordBytes: 65536 });
    await adjust("setSdkPolicy", { cap: "review", mode: "disabled", rules: [] });
    await rpc("review", { dream, score: 4, text: "x" }, "traveler", 403);
    await adjust("setSdkPolicy", { cap: "review", mode: "open", rules: [] });
    await adjust("setSdkPolicy", { cap: "queue", mode: "disabled", rules: [] });
    await rpc("queue", { dream }, "studio", 403);
    await adjust("setSdkPolicy", { cap: "queue", mode: "open", rules: [] });
    console.log(
      "PG: modes, approvals, two policy layers, member isolation, concurrent budgets and replay OK",
    );
  }

  if (!preview) {
    const { verifyRooms } = await import("./checks/check-sealed.mjs");
    await verifyRooms({ rpc, db, instance, builder, hotel, visitKey });
  }
  const r = await notes.set(entry);
  const duplicate = await notes.set(entry);
  assert.equal(duplicate.replay, true);
  assert.deepEqual(duplicate.changes, r.changes);
  await notes.set({ ...entry, value: "X" }, 409);
  const point = (await rpc("checkpoint", {}, "admin")).point;
  await notes.set({ ...entry, revision: r.changes[0].revision, request: uuid(), value: "B" });
  const scope = { scope: "hotel", point, confirmScope: "hotel" };
  await rpc("inspect", scope, "studio", 403);
  const first = await rpc("inspect", scope, "admin");
  const who = (await rpc("me")).id;
  const scoped = { ...scope, scope: "traveler", confirmScope: "traveler", traveler: who };
  await rpc("restore", { ...scoped, confirm: first.plan }, "admin", 409);
  await db.query("UPDATE restore_review SET expires=now()-interval '1 second'");
  await rpc("restore", { ...scope, confirm: first.plan }, "admin", 409);
  const replaced = await rpc("inspect", scope, "admin");
  const plan = await rpc("inspect", scope, "admin");
  assert.notEqual(replaced.plan, plan.plan);
  await rpc("restore", { ...scope, confirm: replaced.plan }, "admin", 409);
  assert.equal(plan.changes, 1);
  await rpc("restore", scope, "admin", 409);
  await rpc("restore", { ...scope, confirm: plan.plan }, "admin");
  await rpc("restore", { ...scope, confirm: plan.plan }, "admin", 409);
  const empty = await rpc("inspect", scope, "admin");
  await rpc("restore", { ...scope, confirm: empty.plan }, "admin", 409);
  await notes.read(entry.key, 409);
  data.epoch = 2;
  const restored = await notes.read(entry.key);
  assert.equal(restored.value, "A");
  const bob = { ...entry, request: uuid(), value: "untouched" };
  await notes.admit("bob");
  await notes.set(bob, 200, "bob");
  await notes.set({ ...entry, revision: restored.revision, request: uuid(), value: "C" });
  const single = await rpc("inspect", scoped, "admin");
  assert.equal(single.changes, 1);
  await rpc("restore", { ...scoped, confirm: single.plan }, "admin");
  data.epoch = 3;
  assert.equal((await notes.read(entry.key, 200, "bob")).value, "untouched");
  const owned = { scope: "dream", confirmScope: "dream", dream, point };
  const appPlan = await rpc("inspect", owned, "studio");
  assert.equal(appPlan.changes, 1);
  await rpc("restore", { ...owned, confirm: appPlan.plan }, "studio");
  data.epoch = 4;
  assert.equal((await notes.read(entry.key, 200, "bob")).value, null);
  const prior = await notes.read(entry.key);
  assert.equal(prior.value, "A");
  console.log(
    "Recovery: scope, expiry, replacement, single-use, empty, traveler isolation and creator restoration OK",
  );
  await notes.remove({ ...entry, revision: prior.revision, request: uuid() });
  assert.equal((await rpc("inspect", scope, "admin")).changes, 0);
  if (!preview)
    await exerciseFiles({
      rpc: (cmd, input, product, status, subject, _, session, _signal, extra) =>
        rpc(cmd, input, product, status, subject, undefined, session, false, undefined, extra),
      data, root, instance, db, backend: useBucket ? "s3" : "local",
    });
  await db.query("update edition set revoked=true");
  await notes.read(entry.key, 410);
  console.log(
    "PG: isolation, ACL, publication, optimistic writes, replay, rollback, deletion, revocation OK",
  );
  }
  oidc.listen(Number(new URL(issuer).port), "127.0.0.1");
  await once(oidc, "listening");
  const site = join(root, "web");
  mkdirSync(join(site, "device"), { recursive: true });
  writeFileSync(join(site, "device/worker.js"), "// device");
  writeFileSync(join(site, "index.html"), `<html data-product="${selected}"></html>`);
  if (programTest)
    cpSync(new URL("../apps/web/v2/dist/traveler/", import.meta.url), site, { recursive: true });
  mockedCallback = app + "/client/callback";
  if (!preview) webRoutes = await accountRoutes(app, isolatedPort, selected);
  await run(
    selected,
    backend,
    {
      ENABLE_WEB: "1",
      WEB_CAPABILITIES: "dreams,localCompute,localState,records,functions,mediaPlayback,notifications,network,backgroundRun,privacy,devices,studio,admin,files,fileUpload,delegation,clipboard,location,camera,microphone",
      ...(webRoutes && { WEB_CONNECTION_POLICY: webRoutes.policy }),
      CLIENT_KEY: keys[selected],
      WEB_ROOT: site,
      PUBLIC_ORIGIN: app,
      HOTEL_ENTRY: hotel,
      OIDC_CLIENT: "demo",
      OIDC_NATIVE_CLIENT: "desktop",
      IDENTITY_GATEWAY: issuer,
      IDENTITY_KEY: visitGate,
      OIDC_ISSUER: trusted,
      OIDC_AUTHORIZE: trusted + "oidc/authorize",
      OIDC_TOKEN: `${issuer}/token`,
      OIDC_JWKS: `${issuer}/jwks`,
    },
    "/client/info",
  );
  const policy = async (file) => {
    const response = await fetch(backend + file);
    assert.equal(response.status, 200);
    await response.arrayBuffer();
    return response.headers.get("content-security-policy") ?? "";
  };
  assert.match(await policy("/device/worker.js"), /'wasm-unsafe-eval'/);
  assert.doesNotMatch(await policy("/"), /unsafe-eval/);
  assert.equal((await fetch(`${backend}/daydream.volume`)).status, 404);
  console.log("Worker CSP and separate web root OK");
  async function installProgram(radio = false, notes = false, points = false) {
    const folder = points ? "points" : notes ? "notes" : radio ? "radio" : "manual";
    const read = (name) =>
      JSON.parse(readFileSync(new URL(`./fixtures/programs/${folder}/${name}`, import.meta.url), "utf8"));
    const pkg = read("dream.json");
    const sum = read("dream.lock.json").packageManifestDigest;
    const source = points
      ? fixtureSource(db, "rewards")
      : notes
        ? fixtureSource(db, "field-notes")
        : radio
          ? fixtureSource(db, "radio")
          : fixtureSource(db, "standalone-manual");
    const revision = points
      ? "a4".repeat(32)
      : notes
        ? "a3".repeat(32)
        : radio
          ? "b481363c3505c12bc1f53b532924743eb8ea9ef972392108b1803894edc5f0b9"
          : "df40c5d995948e206301d52f2139fa05048bb7dabf690012871b10356412d6ce";
    const { id: dream } = await rpc(
      "create",
      {
        slug: points ? "rewards" : notes ? "field-notes" : radio ? "cloud-radio" : "manual",
        summary: points
          ? "领取每天的奖励。"
          : notes
            ? "在本机收藏一小段时光。"
            : radio
              ? "让本机的音乐随你同行。"
              : "通过独立项目打包的说明书",
        category: radio ? "音乐" : "阅读",
        title: points ? "晨光积分" : notes ? "窗边便笺" : radio ? "云海随身听" : "旅者说明书",
        source,
      },
      "studio",
    );
    const signature = sign(
      null,
      Buffer.from(["ddh-program-v1", instance, dream, revision, source, sum].join("\n")),
      builder.privateKey,
    );
    await rpc("queue", { dream, revision }, "studio");
    await db.query(
      "insert into edition(dream_id,digest,version,revision,sdk,manifest,signature) values($1,$2,$3,$4,5,$5,$6)",
      [dream, sum, pkg.version, revision, pkg, signature],
    );
    await db.query("update build_job set status='verified',digest=$1 where dream_id=$2", [
      sum,
      dream,
    ]);
    await rpc("publish", { dream, digest: sum, policy: "compatible" }, "studio");
    return { dream, revision, sum, pkg };
  }
  if (!preview) {
    const { verifyRecords } = await import("./verify-records.mjs");
    await verifyRecords({ rpc, db, builder, instance });
    const { verifyPolicy } = await import("./checks/verify-policy.mjs");
    await verifyPolicy({ rpc, db, builder, instance });
    const { verifyNetwork } = await import("./verify-network.mjs");
    await verifyNetwork({ rpc, db, builder, instance });
    const { verifyPush } = await import("./checks/verify-push.mjs");
    await verifyPush({ rpc, db, builder, instance, pushGateway });
    const { verifyClipboard } = await import("./checks/verify-clipboard.mjs");
    await verifyClipboard({ rpc, db, builder, instance });
    const { verifyLocation } = await import("./checks/verify-location.mjs");
    await verifyLocation({ rpc, db, builder, instance });
    const { verifyBackground } = await import("./verify-background.mjs");
    await verifyBackground({ rpc, db, builder, instance });
    const { verifyCapture } = await import("./checks/verify-capture.mjs");
    await verifyCapture({ rpc, db, builder, instance });
    const { verifyFunctions } = await import("./verify-functions.mjs");
    await verifyFunctions({ rpc, db, builder, instance, hotel, visitKey, connectors });
    const { verifyPrivacy } = await import("./verify-privacy.mjs");
    const originalLogin = await rpc("loginPolicy", {}, "admin");
    assert.deepEqual(originalLogin.modes, ["external"]);
    const bothLogins = await rpc("setLoginPolicy", {
      ...originalLogin, modes: ["external", "internal"],
    }, "admin");
    try {
      await verifyPrivacy({ rpc, db, builder, instance, hotel, keys, visitKey, binaries });
    } finally {
      await rpc("setLoginPolicy", { ...bothLogins, modes: originalLogin.modes }, "admin");
    }
    const { verifySessions } = await import("./verify-sessions.mjs");
    await verifySessions({ rpc, db, builder, instance, hotel, visitKey });
    const { verifyMatrix } = await import("./verify-sdk-matrix.mjs");
    await verifyMatrix({ rpc, db, hotel, keys, builder, instance, visitKey });
    const { verifyDelegation } = await import("./checks/verify-delegation.mjs");
    await verifyDelegation({ rpc, db, builder, instance });
    const { verifyVault } = await import("./verify-vault.mjs");
    await verifyVault({ rpc, db, builder, instance });
    const radio = await installProgram(true);
    const local = {
      dream: radio.dream,
      digest: radio.sum,
      version: radio.pkg.version,
      sdk: 5,
      protocolVersion: 5,
      manifestVersion: 1,
      hostSdkVersion: "0.7.0",
    };
    const media = {
      dream: radio.dream,
      digest: radio.sum,
      allow: ["localCompute", "mediaPlayback"],
    };
    const listing = (await rpc("catalog")).find((x) => x.id === radio.dream);
    assert.equal(listing.manifest.localModule, true);
    assert.equal(listing.manifest.playsAudio, true);
    await rpc("grant", { dream: radio.dream, cap: "open" });
    assert.equal((await rpc("open", local, "traveler", 403)).error, "CONSENT_REQUIRED");
    await rpc("allowProgram", { ...media, allow: ["localCompute"] }, "traveler", 409);
    await rpc("allowProgram", { ...media, digest: "a".repeat(64) }, "traveler", 409);
    await rpc("allowProgram", media);
    assert.deepEqual((await rpc("open", local)).result, radio.pkg);
    const admission = await rpc("check", local);
    const probe = {
      ...local,
      epoch: admission.epoch,
      delegationProbe: { cap: "automationAction", name: "music.pause", version: 1 },
    };
    assert.deepEqual((await rpc("check", probe)).result, {
      allowed: true,
      cap: "automationAction",
    });
    const blocked = async (name, status = 403) =>
      rpc(
        "check",
        { ...probe, delegationProbe: { ...probe.delegationProbe, name } },
        "traveler",
        status,
      );
    await blocked("music.play");
    await blocked("undeclared");
    await rpc("check", { ...probe, epoch: admission.epoch + 1 }, "traveler", 409);
    await rpc("check", { ...probe, delegationProbe: { cap: "unknown" } }, "traveler", 403);
    const playback = (status=200) => rpc("check", { ...probe, delegationProbe: { cap: "backgroundMedia" } },"traveler",status);
    const firstPlayback=(await playback()).result.revision;
    assert.match(firstPlayback,/^\d+$/);
    let revision = (await rpc("sdkPolicy", {}, "admin")).revision;
    for (const mode of ["disabled", "open"]) {
      revision = (
        await rpc("setSdkPolicy", { cap: "automationAction", rules: [], mode, revision }, "admin")
      ).revision;
      await blocked("music.pause", mode === "open" ? 200 : 403);
    }
    assert.equal((await playback()).result.revision,firstPlayback);
    for (const mode of ["disabled","open"]) {
      revision=(await rpc("setSdkPolicy",{cap:"backgroundMedia",rules:[],mode,revision},"admin")).revision;
      if(mode==="disabled") await playback(403);
    }
    assert.notEqual((await playback()).result.revision,firstPlayback);
    console.log(
      "Automation: audience and package scope, undeclared action, stale epoch, capability revocation OK",
    );
    const available = (await rpc("capabilities", { dream: radio.dream })).available;
    for (const cap of media.allow) assert(available.includes(cap));
    let policy = (await rpc("sdkPolicy", {}, "admin")).revision;
    for (const cap of media.allow) {
      for (const mode of ["disabled", "open"]) {
        policy = (await rpc("setSdkPolicy", { cap, mode, rules: [], revision: policy }, "admin"))
          .revision;
        await rpc("check", local, "traveler", mode === "disabled" ? 403 : 200);
      }
    }
    await rpc("revoke", { dream: radio.dream, cap: "open" });
    await rpc("grant", { dream: radio.dream, cap: "open" });
    await rpc("check", local, "traveler", 403);
    console.log("Per-package local and media rights, current policy and consent revocation OK");
    const notes = await installProgram(false, true);
    const identity = {
      ...local,
      dream: notes.dream,
      version: notes.pkg.version,
      digest: notes.sum,
    };
    const download = { ...identity, download: true };
    const caps = ["localCompute", "localState"];
    const settings = await rpc("offlinePolicy", {}, "admin");
    assert.equal(settings.days, 7);
    await rpc("setOfflinePolicy", { days: 0, revision: settings.revision }, "traveler", 403);
    await rpc("allowProgram", { ...identity, allow: ["localCompute"] }, "traveler", 409);
    await rpc("allowProgram", { ...identity, allow: caps });
    const installed = await rpc("open", download);
    assert.equal(installed.offline.validUntil - installed.offline.verifiedAt, 604800);
    assert.equal(installed.offline.proof.revision, notes.revision);
    const approved = installed.offline.agreement;
    assert.equal(approved.account, (await rpc("me", {})).id);
    assert.equal(approved.snapshot.scope, [identity.dream, identity.digest].join("@"));
    assert.equal(approved.snapshot.instance, instance);
    assert.equal(approved.snapshot.digest, installed.offline.issue);
    assert.equal(approved.state.accepted, true);
    assert.equal(installed.result.requirements.localState, notes.pkg.requirements.localState);
    const periodic = await rpc("check", { ...identity, validationOnly: true });
    assert.equal(
      (await db.query("select 1 from activity where dream_id=$1", [notes.dream])).rowCount,
      0,
    );
    assert.equal(periodic.offline.proof, undefined);
    assert.equal(periodic.offline.issue, installed.offline.issue);
    assert.equal(periodic.offline.agreement, undefined);
    const disabled = await rpc(
      "setOfflinePolicy",
      { days: 0, revision: settings.revision },
      "admin",
    );
    await rpc("setOfflinePolicy", { days: -1, revision: settings.revision }, "admin", 409);
    assert.equal((await rpc("check", identity)).offline, undefined);
    assert.equal((await rpc("open", download, "traveler", 403)).error, "OFFLINE_DISABLED");
    await rpc("setOfflinePolicy", { days: 7, revision: disabled.revision }, "admin");
    await rpc("revoke", { dream: notes.dream, cap: "open" });
    await rpc("check", identity, "traveler", 403);
    console.log("Signed offline proof, local record grants, expiry, admin races and revocation OK");
    const { dream, sum, pkg } = await installProgram();
    const ctx = {
      dream,
      digest: sum,
      version: pkg.version,
      sdk: 5,
      hostSdkVersion: "0.7.0",
      protocolVersion: 5,
      manifestVersion: 1,
    };
    await rpc("open", ctx, "traveler", 403);
    await rpc("grant", { dream, cap: "open" });
    assert.deepEqual((await rpc("open", ctx)).result, pkg);
    assert.equal((await rpc("check", ctx)).state, "CURRENT");
    const { verifyProgramHold } = await import("./checks/verify-protocol.mjs");
    await verifyProgramHold({ rpc, ctx, db });
    await rpc("read", ctx, "traveler", 403);
    await rpc("write", ctx, "traveler", 403);
    await rpc("open", { ...ctx, protocolVersion: 4 }, "traveler", 409);
    await rpc("open", { ...ctx, manifestVersion: undefined }, "traveler", 400);
    await rpc("open", { ...ctx, hostSdkVersion: "1.2.0" });
    const altered = structuredClone(pkg);
    altered.layers.main.body = "YQ";
    await db.query("update edition set manifest=$1 where dream_id=$2", [altered, dream]);
    await rpc("open", ctx, "traveler", 400);
    console.log(
      "Protocol 5 publication, integrity checks, operation boundary and independent SDK version OK",
    );
  }
  if (preview) {
    await db.query("update edition set revoked=false");
    // Opt-in only on the disposable preview issuer. No changes to deployed defaults.
    if (selected === "traveler" && process.argv[5] === "--test-reader") {
      const cap = "e2eeRead";
      const { revision } = await rpc("sdkPolicy", {}, "admin");
      const change = await rpc("setSdkPolicy", { cap, revision, mode: "open", rules: [] }, "admin");
      await rpc(
        "trustReader",
        { cap, target: dream, digest, trusted: true, revision: change.revision },
        "admin",
      );
    }
    await rpc("revoke", { dream, cap: "open" });
    {
      const { stageProgram } = await import("./checks/program-fixture.mjs");
      const { workspaceSamples } = await import("./checks/workspace-samples.mjs");
      const source = fixtureSource(db, "almanac");
      const { id: almanac } = await rpc(
        "create",
        {
          slug: "almanac",
          summary: "在不同的夜晚查阅星空",
          category: "自然",
          title: "星空年鉴",
          source,
        },
        "studio",
      );
      const edition = await stageProgram(
        { rpc, db, builder, instance },
        { dream: almanac, revision, source, pkg: workspaceSamples()[1] },
      );
      await rpc("publish", { dream: almanac, digest: edition.digest, policy: "compatible" }, "studio");
    }
    if (programTest) {
      const initial = await rpc("functionPolicy", {}, "admin");
      assert.equal(initial.enabled, false);
      await rpc("setFunctionPolicy", { ...initial, enabled: true }, "admin");
      await installProgram(false, false, true);
      await installProgram(true);
      const { sum, revision } = await installProgram();
      assert.match(await policy("/device/program.worker.js"), /'wasm-unsafe-eval'/);
      console.log("Signed local project", revision, sum, "press Enter to stop");
      await once(process.stdin, "data");
      process.stdin.destroy();
    } else {
      const { createRequire } = await import("node:module");
      const web = createRequire(new URL("../apps/web/package.json", import.meta.url));
      const { createServer } = await import("node:url").then(
        (m) => import(m.pathToFileURL(web.resolve("vite")).href),
      );
      process.env.VITE_PRODUCT = selected;
      vite = await createServer({
        configFile: resolve("apps/web/v2/vite.config.mjs"),
        server: { port: 5173, strictPort: true, host: "127.0.0.1" },
      });
      await vite.listen();
      console.log(
        "TEST ISSUER · LOCAL DATA ONLY · http://127.0.0.1:5173/lab.html · press Enter to stop",
      );
      await once(process.stdin, "data");
      process.stdin.destroy();
    }
  } else {
    const post = (cmd, cookie = "", origin = app, route) =>
      fetch(`${app}/client/${cmd}`, {
        method: "POST",
        headers: { cookie, origin, "x-daydream": "4", "content-type": "application/json" },
        body: JSON.stringify({ command: "me", subject: "bob", legal, route }),
      });
    assert.equal((await post("login", "", "https://other.invalid")).status, 403);
    if (pushGateway) {
      // The disposable fixture republishes hotel terms when a push provider
      // is added. Require stale consent to fail before testing method policy.
      const stale = await post("login");
      assert.equal(stale.status, 409);
      assert.equal((await stale.json()).error, "LEGAL_REVIEW_STALE");
      const info = await fetch(`${app}/client/info`);
      assert.equal(info.status, 200);
      const current = agreement((await info.json()).legal);
      assert.notEqual(current.issue, legal.issue);
      legal = current;
    }
    assert.equal((await post("login?mode=internal")).status, 403);
    await rpc("loginPolicy", {}, "traveler", 403);
    const initial = await rpc("loginPolicy", {}, "admin");
    assert.deepEqual(initial.modes, ["external"]);
    await rpc("setLoginPolicy", { ...initial, modes: [] }, "admin", 400);
    const policy = await rpc(
      "setLoginPolicy",
      { ...initial, modes: ["external", "internal"] },
      "admin",
    );
    assert.deepEqual(policy.modes, ["external", "internal"]);
    assert.equal((await post("login?mode=internal")).status, 403);
    const beforeChange = await post("login");
    const oldState = (await loginParams(beforeChange)).get("state");
    const oldPending = beforeChange.headers.get("set-cookie").split(";")[0];
    const restricted = await rpc("setLoginPolicy", { ...policy, modes: ["internal"] }, "admin");
    await rpc("setLoginPolicy", policy, "admin", 409);
    assert.equal((await post("login")).status, 403);
    const invalidated = await fetch(`${app}/client/callback?state=${oldState}&code=unused`, {
      headers: { cookie: oldPending },
      redirect: "manual",
    });
    assert.equal(invalidated.status, 403);
    await rpc("setLoginPolicy", { ...restricted, modes: policy.modes }, "admin");
    const native = async (port) =>
      fetch(`${app}/client/login`, {
        method: "POST",
        headers: { origin: app, "x-daydream": "4", "x-loopback-port": port },
        body: JSON.stringify({ legal }),
      });
    assert.equal((await native("80")).status, 400);
    const options = await loginParams(await native("50001"));
    assert.equal(options.get("redirect_uri"), "http://127.0.0.1:50001/client/callback");
    assert.equal(options.get("client_id"), "desktop");
    await webRoutes.rejectedSettings();
    const firstRoute = await webRoutes.prepare("first");
    const login = await webRoutes.ensure("first", () =>
      post("login", firstRoute.cookie, app, firstRoute.route));
    auth = await loginParams(login);
    const cookie = login.headers.getSetCookie()[0].split(";")[0];
    const cb = () =>
      fetch(`${app}/client/callback?state=${auth.get("state")}&code=synthetic`, {
        redirect: "manual",
        headers: { cookie },
      });
    const result = await webRoutes.ensure("first", cb);
    assert.equal(result.status, 303);
    assert.equal((await cb()).status, 401);
    const session = await webRoutes.ensure("first", () =>
      confirmWeb(app, result, { product: selected }));
    assert.equal((await (await post("rpc", session)).json()).name, "旅者");
    const alice = await (await webRoutes.ensure("first", () => post("rpc", session))).json();
    assert.equal(alice.route, firstRoute.route);
    function send(route, sid, context, data) {
      return fetch(`${app}/client/${route}`, {
        method: "POST",
        headers: {
          cookie: sid,
          origin: app,
          "x-daydream": "4",
          "content-type": "application/json",
          "x-daydream-context": context,
        },
        body: JSON.stringify(data),
      });
    }
    const { verifyEditions } = await import("./checks/verify-editions.mjs");
    // Independent temporary browser for the slow version listener. Do not add
    // this login to Alice's browser or reuse it in the account-switch tests.
    const jar = (res) => res.headers.getSetCookie()[0].split(";")[0];
    const parallelLogin = await post("login");
    const previous = { auth, testSubject };
    let slowSession;
    try {
      auth = await loginParams(parallelLogin);
      testSubject = "bob";
      const callback = await fetch(
        `${app}/client/callback?state=${auth.get("state")}&code=synthetic`,
        { redirect: "manual", headers: { cookie: jar(parallelLogin) } },
      );
      assert.equal(callback.status, 303);
      slowSession = await confirmWeb(app, callback, { product: selected });
    } finally {
      ({ auth, testSubject } = previous);
    }
    const slowActor = await (await post("rpc", slowSession)).json();
    assert.equal(slowActor.name, "Bob");
    assert.notEqual(slowActor.id, alice.id);
    try {
      await verifyEditions({ db, rpc, builder, instance, app, alice, session, send, slowSession });
    } finally {
      assert.equal((await send("logout", slowSession, slowActor.context, {})).status, 200);
    }
    const { verifyPushStream } = await import("./checks/verify-push.mjs");
    await verifyPushStream({ db, alice, session, send });
    const list = async (sid) => (await send("accounts", sid, "", { action: "list" })).json();
    const paused = await send("accounts", session, alice.context, { action: "add" });
    assert.equal(paused.status, 200);
    const holding = jar(paused);
    assert.equal((await post("rpc", holding)).status, 401);
    assert.equal((await list(holding)).others[0].id, alice.id);
    assert.equal((await post("rpc", session)).status, 401);
    const secondRoute = await webRoutes.prepare("second", holding);
    const next = await webRoutes.ensure("second", () =>
      post("login", secondRoute.cookie, app, secondRoute.route));
    assert.equal(next.status, 200);
    auth = await loginParams(next);
    testSubject = "bob";
    const incoming = await fetch(
      `${app}/client/callback?state=${auth.get("state")}&code=synthetic`,
      { redirect: "manual", headers: { cookie: jar(next) } },
    );
    assert.equal(incoming.status, 303);
    const second = await webRoutes.ensure("second", () =>
      confirmWeb(app, incoming, { product: selected }));
    const bobAccount = await (await webRoutes.ensure("second", () => post("rpc", second))).json();
    assert.equal(bobAccount.route, secondRoute.route);
    assert.notEqual(firstRoute.route, secondRoute.route);
    await webRoutes.unavailable("second", () => post("rpc", second));
    assert.equal(bobAccount.name, "Bob");
    assert.notEqual(bobAccount.context, alice.context);
    assert.equal(
      (
        await send("rpc", second, alice.context, {
          command: "review",
          data: { dream, score: 1, text: "stale" },
        })
      ).status,
      409,
    );
    assert.equal(
      (await send("rpc", second, bobAccount.context, { command: "catalog" })).status,
      200,
    );
    assert.equal((await send("logout", second, alice.context, {})).status, 409);
    assert.equal((await post("rpc", holding)).status, 401);
    const resumed = await send("accounts", second, bobAccount.context, {
      action: "switch",
      target: alice.id,
    });
    assert.equal(resumed.status, 200);
    const back = jar(resumed);
    const active = await (await webRoutes.ensure("first", () => post("rpc", back))).json();
    assert.equal(active.route, firstRoute.route);
    assert.equal(active.id, alice.id);
    assert.notEqual(active.context, alice.context);
    assert.equal((await send("rpc", back, alice.context, { command: "catalog" })).status, 409);
    assert.equal((await post("rpc", second)).status, 401);
    const removed = await send("accounts", back, active.context, {
      action: "forget",
      target: bobAccount.id,
    });
    assert.equal(removed.status, 200);
    assert.equal(removed.headers.get("set-cookie"), null);
    assert.equal((await removed.json()).context, active.context);
    const lastCookie = back;
    assert.equal((await send("rpc", back, active.context, { command: "catalog" })).status, 200);
    assert.equal((await send("accounts", back, active.context, {
      action: "switch", target: bobAccount.id,
    })).status, 409);
    assert.equal((await list(back)).context, active.context);
    const alone = await list(lastCookie);
    assert.deepEqual(alone.others, []);
    assert.equal((await send("logout", lastCookie, alone.context, {})).status, 200);
    assert.equal((await post("rpc", lastCookie)).status, 401);
    console.log("Web account isolation, expired cookies, stale writes, switch and forget OK");
    // A remembered profile must survive without retaining authorization. The
    // selected profile reuses its own route and can only reopen the same ID.
    const savedRoute = await webRoutes.prepare("first");
    const enterProfile = async (who, browserCookie, route, pool = "first") => {
      testSubject = who;
      const request = (operation) => pool ? webRoutes.ensure(pool, operation) : operation();
      const started = await request(() => post("login", browserCookie, app, route));
      assert.equal(started.status, 200);
      auth = await loginParams(started);
      return request(() => fetch(
        app + "/client/callback?state=" + auth.get("state") + "&code=synthetic",
        { redirect: "manual", headers: { cookie: jar(started) } },
      ));
    };
    const savedCallback = await enterProfile("alice", savedRoute.cookie, savedRoute.route);
    const savedSession = await confirmWeb(app, savedCallback, {
      retention: { rememberAccount: true, keepLoggedIn: false, autoLogin: false,
        retainDeviceKeys: false, retainLocalData: true, backgroundOnline: false },
    });
    const savedAccount = await (await post("rpc", savedSession)).json();
    assert.equal(savedAccount.id, alice.id);
    assert.equal(savedAccount.loginChoices.retention.keepLoggedIn, false);
    assert.equal(savedAccount.loginChoices.retention.retainLocalData, true);
    const noVisit = savedSession.split(";")[0];
    assert.equal((await post("rpc", noVisit)).status, 401);
    const remembered = await list(noVisit);
    assert.equal(remembered.current, null);
    assert.equal(remembered.others[0].requiresLogin, true);
    assert.equal(remembered.others[0].hasRoute, true);
    assert.equal((await send("accounts", noVisit, remembered.context, {
      action: "switch", target: alice.id,
    })).status, 409);
    const selectedProfile = await send("accounts", noVisit, remembered.context, {
      action: "reenter", target: alice.id,
    });
    assert.equal(selectedProfile.status, 200);
    const selectedSid = jar(selectedProfile);
    const mismatch = await enterProfile("bob", selectedSid);
    assert.equal(mismatch.status, 409);
    assert.equal((await list(selectedSid)).selected, alice.id);
    const resumedProfile = await enterProfile("alice", selectedSid);
    const newLogin = await confirmWeb(app, resumedProfile);
    const reopened = await (await post("rpc", newLogin)).json();
    assert.equal(reopened.id, alice.id);
    assert.equal(reopened.route, savedRoute.route);
    const changeRoute = await send("accounts", newLogin, reopened.context, {
      action: "reconfigure", target: alice.id,
    });
    assert.equal(changeRoute.status, 200);
    const changeSid = jar(changeRoute);
    const candidate = await webRoutes.prepare("second", changeSid);
    const change = await post("login", candidate.cookie, app, candidate.route);
    assert.equal(change.status, 200);
    auth = await loginParams(change);
    const pendingChange = await fetch(
      app + "/client/callback?state=" + auth.get("state") + "&code=synthetic",
      { redirect: "manual", headers: { cookie: jar(change) } },
    );
    await confirmWeb(app, pendingChange, { decision:"cancel" });
    const afterCancel = await list(changeSid);
    const resumeOriginal = await send("accounts", changeSid, afterCancel.context, {
      action:"switch", target:alice.id,
    });
    assert.equal(resumeOriginal.status,200);
    const originalSid = jar(resumeOriginal);
    const original = await (await post("rpc",originalSid)).json();
    assert.equal(original.route,savedRoute.route);
    assert.equal((await send("logout", originalSid, original.context, {})).status, 200);
    console.log("Web remembered profile, required reauthentication and route binding OK");
    const { verifyWebRetention } = await import("./checks/verify-web-retention.mjs");
    await verifyWebRetention({ app, alice, enterProfile, jar, list, post, send, webRoutes });
    const endpoint = `http://127.0.0.1:${await isolatedPort()}`;
    mockedCallback = endpoint + "/client/callback";
    const nativeBase = "http://127.0.0.1:" + (await isolatedPort());
    const publicEndpoint = new URL(trusted).origin;
    const direct = {
      CLIENT_KEY: keys.traveler,
      PUBLIC_ORIGIN: publicEndpoint,
      HOTEL_ENTRY: hotel,
      OIDC_NATIVE_CLIENT: "demo",
      OIDC_ISSUER: trusted,
      OIDC_AUTHORIZE: trusted + "oidc/authorize",
      OIDC_TOKEN: issuer + "/visit/token",
      OIDC_JWKS: issuer + "/jwks",
      IDENTITY_GATEWAY: issuer,
      IDENTITY_KEY: visitGate,
      AUTH_METHODS: "external,internal",
    };
    await run("traveler", nativeBase, direct, "/client/info");
    nativeIngress = await nativeRoute(
      publicEndpoint,
      nativeBase,
      routeCertificate(root, new URL(publicEndpoint).hostname),
    );
    const discovery = await (await nativeIngress.send("/client/info")).json();
    assert.equal(discovery.publicOrigin, publicEndpoint);
    assert.equal(discovery.approvalOrigin, publicEndpoint);
    assert(discovery.nativeModes.includes("internal"));
    const localPost = (path, headers = {}, body = {}) =>
      nativeIngress.send("/client/" + path, {
        method: "POST",
        headers: { origin: publicEndpoint, "x-daydream": "4", "content-type": "application/json", ...headers },
        body: JSON.stringify(body),
      });
    const unbound = await localPost("login?mode=internal", { "x-loopback-port": "54321" }, { legal });
    assert.equal(unbound.status, 403);
    assert.equal(unbound.headers.get("set-cookie"), null);
    await run(
      "traveler",
      endpoint,
      {
        ENABLE_WEB: "1",
      WEB_CAPABILITIES: "dreams,localCompute,localState,records,functions,mediaPlayback,notifications,network,backgroundRun,privacy,devices,studio,admin,files,fileUpload,delegation,clipboard,location,camera,microphone",
        CLIENT_KEY: keys.traveler,
        WEB_ROOT: site,
        PUBLIC_ORIGIN: endpoint,
        HOTEL_ENTRY: hotel,
        OIDC_CLIENT: "demo",
        OIDC_ISSUER: trusted,
        OIDC_AUTHORIZE: `${trusted}oidc/authorize`,
        OIDC_TOKEN: `${issuer}/visit/token`,
        OIDC_JWKS: `${issuer}/jwks`,
        IDENTITY_GATEWAY: issuer,
        IDENTITY_KEY: visitGate,
        AUTH_METHODS: "external,internal",
      },
      "/client/info",
    );
    const browserPost = (path, headers = {}, body = {}) =>
      fetch(`${endpoint}/client/${path}`, {
        method: "POST",
        headers: {
          origin: endpoint,
          "x-daydream": "4",
          "content-type": "application/json",
          ...headers,
        },
        body: JSON.stringify(body),
        redirect: "manual",
      });
    const directInternal = await browserPost(
      "login?mode=internal",
      { "x-loopback-port": "54321", "sec-daydream-native": "1", "sec-fetch-site": "same-origin" },
      { legal },
    );
    assert.equal(directInternal.status, 403);
    assert.equal(directInternal.headers.get("set-cookie"), null);
    const invoke = browserPost;
    const enter = async (mode, choice, local = false) => {
      const invoke = local ? localPost : browserPost;
      confirm = choice;
      testSubject = "alice";
      const first = await invoke(
        `login?mode=${mode}`,
        local
          ? { "x-loopback-port": "54321", ...(mode === "internal" ? { "sec-daydream-native": "1" } : {}) }
          : {},
        { cloudPrivacy: true, legal },
      );
      const proof = (await first.clone().json()).nativeProof;
      if (local && mode === "internal") assert(/^[\w-]{43}$/.test(proof));
      else assert.equal(proof, undefined);
      auth = await loginParams(first);
      const params = new URLSearchParams({ state: auth.get("state"), code: "synthetic" });
      const resume = () => {
        if (proof) return nativeIngress.send("/client/native-callback",
          nativeCallback(publicEndpoint, jar(first), proof, params));
        const path = "/client/callback?" + params;
        const options = { headers: { cookie: jar(first) }, redirect: "manual" };
        return local ? nativeIngress.send(path, options) : fetch(endpoint + path, options);
      };
      const callback = await resume();
      assert.equal(callback.status, 303);
      assert.equal((await resume()).status, proof ? 403 : 401);
      const headers = { cookie: local ? jar(callback) : await confirmWeb(endpoint, callback) };
      const guard = callback.headers.get("x-hotel-visit");
      if (!local) assert.equal(guard, null);
      if (guard) headers["x-hotel-visit"] = guard;
      if (proof) {
        headers["x-hotel-privacy"] = callback.headers.get("x-hotel-privacy");
        assert([headers["x-hotel-privacy"], guard].every((token) => /^[\w-]{43}$/.test(token)));
      }
      if (local) {
        assert.match(headers.cookie, /^__Host-ddh-traveler-staged=/);
        assert.equal((await invoke("rpc", headers, { command: "me" })).status, 401);
        const review = await invoke("native-summary", headers);
        assert.equal(review.status, 200);
        assert.equal((await invoke("native-summary", headers)).status, 401);
        const summary = await review.json();
        assert.deepEqual(Object.keys(summary).sort(), ["id", "instance", "loginChoices", "name", "product"]);
        assert.equal(summary.instance, instance);
        headers.cookie = jar(review);
        assert.match(headers.cookie, /^__Host-ddh-traveler-confirm=/);
        assert.equal((await invoke("rpc", headers, { command: "me" })).status, 401);
        const approved = await invoke("native-confirm", headers);
        assert.equal(approved.status, 204);
        assert.equal((await invoke("native-confirm", headers)).status, 401);
        headers.cookie = jar(approved);
        assert.match(headers.cookie, /^__Host-ddh-traveler-session=/);
        assert.equal((await invoke("rpc", headers, { command: "catalog" })).status, 401);
      }
      const account = async (h = headers) =>
        (
          await invoke("rpc", h, {
            command: "me",
            data: { privacy: true, cloudPrivacy: true, device: true, visitReceipt: visitProof },
          })
        ).json();
      const me = await account();
      assert.equal(me.loginChoices.cloudPrivacy, choice === "accept");
      assert.equal(me.loginChoices.localPrivacy, false);
      assert.equal(me.loginChoices.device, false);
      assert.equal(typeof me.loginChoices.preset, "string");
      assert.deepEqual(
        me.loginChoices.cloudAllowed,
        choice === "accept" ? ["cloudPrivacyRead"] : [],
      );
      if (me.context) headers["x-daydream-context"] = me.context;
      return { account, headers, invoke, cloud: async () => (await account()).loginChoices.cloudPrivacy };
    };
    const interactive = await enter("external", "accept");
    const separate = await enter("internal", "replay");
    assert.equal(await separate.cloud(), false);
    assert.equal(await interactive.cloud(), true);
    const directClose = await invoke("rpc", interactive.headers, {
      command: "closeLoginChoice",
      data: { scope: "cloudPrivacy" },
    });
    assert.equal(directClose.status, 403);
    assert.equal((await directClose.json()).error, "HIGHER_PRIVILEGE_REQUIRED");
    const directForget = await invoke("rpc", interactive.headers, {
      command: "forgetPrivacy",
      data: { object: "11111111-1111-4111-8111-111111111111" },
    });
    assert.equal(directForget.status, 403);
    assert.equal((await directForget.json()).error, "HIGHER_PRIVILEGE_REQUIRED");
    assert.equal(await interactive.cloud(), true);
    const local = await enter("internal", "accept", true);
    assert.equal(
      (await local.account({ cookie: local.headers.cookie })).loginChoices.cloudPrivacy,
      false,
    );
    assert.equal(await local.cloud(), true);
    const absent = await enter("external", "skip");
    assert.equal(await absent.cloud(), false);
    assert.equal((await localPost("logout", local.headers)).status, 200);
    assert.equal((await localPost("rpc", local.headers, { command: "me" })).status, 401);
    console.log(
      "Cloud login: external and isolated, replay, forged client fields, cold native restore, revoke and logout OK",
    );
    assert.equal((await post("rpc", session)).status, 401);
    const oldNative = await enter("internal", "accept", true);
    const sessions = [oldNative, interactive, separate, absent];
    const refused = async () => {
      const statuses = await Promise.all(
        sessions.map(
          async ({ headers, invoke }) =>
            (await invoke("rpc", headers, { command: "me", data: { legal, legalSequence: 1 } }))
              .status,
        ),
      );
      assert.deepEqual(
        statuses,
        sessions.map(() => 401),
      );
    };
    assert.equal(
      (
        await invoke("rpc", interactive.headers, {
          command: "legalWithdraw",
          data: { issue: legal.issue },
        })
      ).status,
      200,
    );
    await refused();
    const current = await enter("external", "skip");
    await refused();
    assert.equal((await current.account()).loginChoices.cloudPrivacy, false);
    console.log(
      "New consent after withdrawal cannot revive native or web sessions through the client backend",
    );
    console.log(
      "OIDC test issuer: S256, session, callback replay, cross-origin rejection and logout OK",
    );
  }
}
try {
  await runSuite();
} finally {
  nativeIngress?.close();
  webRoutes?.close();
  registry.close();
  connectors?.close();
  if (vite) await vite.close();
  for (const child of children.reverse())
    if (child.exitCode === null) {
      child.kill();
      await once(child, "exit");
    }
  oidc.close();
  await db.end();
}
